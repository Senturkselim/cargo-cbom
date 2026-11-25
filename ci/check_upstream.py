#!/usr/bin/env python3
"""Weekly upstream check for cargo-cbom (.github/workflows/upstream.yml).

Rules describe how crates behave in specific versions, and crates change. This
script catches two kinds of drift:

1. Probes (ci/probes.toml): throwaway crates resolved against the newest
   crates.io releases. The TLS rules cargo-cbom reports for each probe must
   equal its `expect` list. A difference usually means an upstream release
   changed a default (for example a client starting to prefer post-quantum key
   exchange) or a new major version that no rule models yet.
2. Rule features (rules/rules.toml): every feature a rule matches on must exist
   in the newest release within the rule's version range. A renamed feature
   makes a rule silently stop matching.

It writes a Markdown report (stdout, --report FILE, and the GitHub job summary)
and exits with 0 when nothing drifted, 1 on drift, 2 on errors.

Usage: python3 ci/check_upstream.py --bin target/release/cargo-cbom [--report FILE]

Needs Python 3.11+ (tomllib), cargo, and network access to crates.io.
"""

import argparse
import functools
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INDEX = "https://index.crates.io"
USER_AGENT = "cargo-cbom upstream check (https://github.com/Senturkselim/cargo-cbom)"


# --- versions -----------------------------------------------------------------
# Same semantics as cargo-cbom's VersionConstraint: semver precedence including
# pre-releases, build metadata ignored.


def parse_version(v):
    core, _, pre = v.split("+")[0].partition("-")
    return tuple(int(x) for x in core.split(".")), pre


def pre_key(pre):
    if not pre:
        return (1,)
    ids = []
    for part in pre.split("."):
        ids.append((0, int(part), "") if part.isdigit() else (1, 0, part))
    return (0, tuple(ids))


def compare(a, b):
    (core_a, pre_a), (core_b, pre_b) = parse_version(a), parse_version(b)
    if core_a != core_b:
        return -1 if core_a < core_b else 1
    ka, kb = pre_key(pre_a), pre_key(pre_b)
    return 0 if ka == kb else (-1 if ka < kb else 1)


def in_range(version, constraint):
    if not constraint:
        return True
    for part in constraint.split(","):
        part = part.strip()
        for op in (">=", "<=", ">", "<", "="):
            if part.startswith(op):
                c = compare(version, part[len(op):].strip())
                ok = {">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0, "=": c == 0}[op]
                if not ok:
                    return False
                break
        else:
            raise ValueError(f"bad comparison {part!r} in {constraint!r}")
    return True


def is_prerelease(version):
    return "-" in version.split("+")[0]


# --- crates.io index ------------------------------------------------------------


@functools.cache
def index_entries(crate):
    name = crate.lower()
    if len(name) <= 2:
        path = f"{len(name)}/{name}"
    elif len(name) == 3:
        path = f"3/{name[0]}/{name}"
    else:
        path = f"{name[:2]}/{name[2:4]}/{name}"
    req = urllib.request.Request(f"{INDEX}/{path}", headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return [json.loads(line) for line in resp.read().decode().splitlines() if line]


def feature_names(entry):
    """Explicit features plus the implicit ones Cargo creates for optional
    dependencies that no feature refers to as `dep:name`."""
    features = {**entry.get("features", {}), **(entry.get("features2") or {})}
    names = set(features)
    used = {v[4:] for values in features.values() for v in values if v.startswith("dep:")}
    names |= {d["name"] for d in entry["deps"] if d.get("optional") and d["name"] not in used}
    return names


def newest_in_range(crate, constraint):
    """Newest non-yanked release in range, preferring stable releases."""
    entries = [e for e in index_entries(crate) if not e["yanked"] and in_range(e["vers"], constraint)]
    stable = [e for e in entries if not is_prerelease(e["vers"])]
    pool = stable or entries
    if not pool:
        return None
    return max(pool, key=functools.cmp_to_key(lambda a, b: compare(a["vers"], b["vers"])))


# --- checks -----------------------------------------------------------------------


def run_probe(binary, probe):
    """Returns (reported TLS rules, resolved versions, error)."""
    with tempfile.TemporaryDirectory(prefix="cargo-cbom-probe-") as tmp:
        tmp = Path(tmp)
        (tmp / "src").mkdir()
        (tmp / "src" / "lib.rs").write_text("")
        deps = "\n".join(probe["dependencies"])
        (tmp / "Cargo.toml").write_text(
            '[package]\nname = "probe"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n\n'
            f"[dependencies]\n{deps}\n\n[workspace]\n"
        )
        proc = subprocess.run(
            [binary, "--manifest-path", str(tmp / "Cargo.toml"), "--format", "json"],
            capture_output=True,
            text=True,
            env={**os.environ, "CARGO_TERM_COLOR": "never"},
        )
        if proc.returncode not in (0, 1):
            return None, [], proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "cargo-cbom failed"
        report = json.loads(proc.stdout)
        tls = sorted({f["rule"] for f in report["findings"] if f.get("category") == "tls"})
        lock = tomllib.loads((tmp / "Cargo.lock").read_text())
        wanted = {line.split("=")[0].strip() for line in probe["dependencies"]}
        wanted |= {f["package"]["name"] for f in report["findings"] if f.get("category") == "tls"}
        resolved = sorted(
            f"{p['name']} {p['version']}" for p in lock.get("package", []) if p["name"] in wanted
        )
        return tls, resolved, None


def check_probes(binary):
    rows, drift = [], 0
    probes = tomllib.loads((ROOT / "ci" / "probes.toml").read_text())["probe"]
    for probe in probes:
        expected = sorted(probe["expect"])
        reported, resolved, error = run_probe(binary, probe)
        if error:
            drift += 1
            rows.append((probe["name"], expected, f"error: {error}", resolved, False))
        else:
            ok = reported == expected
            drift += not ok
            rows.append((probe["name"], expected, reported, resolved, ok))
    return rows, drift


def check_rule_features():
    rules = tomllib.loads((ROOT / "rules" / "rules.toml").read_text())["rule"]
    problems, checked = [], 0
    for rule in rules:
        features = rule.get("features_all", []) + rule.get("features_any", []) + rule.get("features_none", [])
        if not features:
            continue
        checked += 1
        entry = newest_in_range(rule["crate"], rule.get("versions"))
        if entry is None:
            problems.append(f"`{rule['id']}`: no release of {rule['crate']} matches `{rule.get('versions')}`")
            continue
        missing = [f for f in features if f not in feature_names(entry)]
        if missing:
            problems.append(
                f"`{rule['id']}`: {rule['crate']} {entry['vers']} has no feature "
                + ", ".join(f"`{f}`" for f in missing)
            )
    return problems, checked


def cell(value):
    if isinstance(value, list):
        return ", ".join(f"`{v}`" for v in value) if value else "none"
    return value


def render(rows, probe_drift, problems, checked):
    out = ["## cargo-cbom upstream check", ""]
    out += ["### TLS verdicts of probe projects", ""]
    out += ["| | Probe | Expected | Reported | Resolved |", "|---|---|---|---|---|"]
    for name, expected, reported, resolved, ok in rows:
        mark = "✅" if ok else "❌"
        out.append(f"| {mark} | {name} | {cell(expected)} | {cell(reported)} | {', '.join(resolved)} |")
    out += ["", "### Rule features", ""]
    if problems:
        out += [f"- {p}" for p in problems]
    else:
        out.append(f"All {checked} rules that match on features still find them upstream.")
    if probe_drift or problems:
        out += [
            "",
            "### What to do",
            "",
            "- A changed verdict: read the crate's release notes and source for the new "
            "version, then update `rules/rules.toml` (with examples), `ci/probes.toml` and, "
            "if the crate is listed there, the table in `README.md`.",
            "- A missing feature: the crate renamed or removed it; adjust the rule's "
            "conditions and version range.",
        ]
    return "\n".join(out) + "\n"


def publish(report, report_path):
    sys.stdout.write(report)
    if report_path:
        Path(report_path).write_text(report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bin", required=True, help="path to the cargo-cbom binary")
    parser.add_argument("--report", help="also write the Markdown report to this file")
    args = parser.parse_args()
    try:
        rows, probe_drift = check_probes(str(Path(args.bin).resolve()))
        problems, checked = check_rule_features()
    except Exception as err:  # network errors, malformed files
        publish(f"## cargo-cbom upstream check\n\nThe check itself failed: `{err}`\n", args.report)
        return 2
    publish(render(rows, probe_drift, problems, checked), args.report)
    return 1 if probe_drift or problems else 0


if __name__ == "__main__":
    sys.exit(main())
