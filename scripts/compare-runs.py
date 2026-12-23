#!/usr/bin/env python3
"""Compare the security reports of two runs of the security-scan workflow.

The workflow is report-only and every run stands on its own: without a comparison
there is no way to tell a finding that has been there for weeks from one that
appeared last night. This script downloads the artifacts of two runs with `gh`
and prints, per tool, what is NEW, what is STILL THERE and what is FIXED.

Usage (one repo, the last two scheduled runs):
    scripts/compare-runs.py --repo zcsadmin/agent-chat-server

Usage (explicit runs, several repos, machine-readable output):
    scripts/compare-runs.py --repo zcsadmin/agent-chat-server --new 123 --old 120
    scripts/compare-runs.py --repo zcsadmin/aip-config-api --repo zcsadmin/aip-agents-api
    scripts/compare-runs.py --repo zcsadmin/agent-chat-server --json

Needs the `gh` CLI, authenticated with read access to the repositories.
"""

import argparse
import hashlib
import json
import shutil
from collections import Counter
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_WORKFLOW = "on-pr_security-scan.yml"


def gh(args, check=True):
    result = subprocess.run(
        ["gh", *args], capture_output=True, text=True, check=False
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args)} failed: {result.stderr.strip()}")
    return result


def list_runs(repo, workflow, event, limit):
    out = gh([
        "run", "list", "--repo", repo, "--workflow", workflow,
        "--limit", str(limit), "--json", "databaseId,createdAt,conclusion,event,headSha",
    ]).stdout
    runs = json.loads(out)
    if event:
        runs = [r for r in runs if r["event"] == event]
    return runs


def download_artifacts(repo, run_id, dest):
    """Download every artifact of a run. Returns the directory, or None if the
    run has no artifact at all (a run from before the artifacts were added)."""
    dest.mkdir(parents=True, exist_ok=True)
    result = gh(["run", "download", str(run_id), "--repo", repo, "--dir", str(dest)], check=False)
    if result.returncode != 0:
        # `gh run download` fails when the run has no artifacts, and when they
        # have expired: both mean there is nothing to compare.
        return None
    return dest


def read_json(path):
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text() or "null")
    except json.JSONDecodeError:
        return None


# --- findings: each tool is reduced to {key: label} -------------------------


def semgrep_findings(root):
    data = read_json(root / "semgrep" / "semgrep.json")
    if data is None:
        return None
    findings = {}
    seen = Counter()
    for r in data.get("results", []):
        check_id = r.get("check_id", "?")
        path = r.get("path", "?")
        extra = r.get("extra") or {}
        line = (r.get("start") or {}).get("line", "?")
        # extra.fingerprint is "requires login" in Semgrep CE, so the identity is
        # the rule, the file and the matched code: the line number alone would make
        # every finding below an added line look new.
        matched = " ".join((extra.get("lines") or "").split())
        digest = hashlib.sha1(matched.encode()).hexdigest()[:12] if matched else f"line{line}"
        key = f"{check_id}|{path}|{digest}"
        # The same rule can match identical code several times in one file: number
        # the repetitions, so fixing one of them shows up as one finding fixed.
        seen[key] += 1
        findings[f"{key}#{seen[key]}"] = f"{check_id}  {path}:{line}"
    return findings


def trivy_findings(root):
    files = [root / "trivy" / "trivy-libraries.json", root / "trivy" / "trivy-image.json"]
    if not any(f.is_file() for f in files):
        return None
    findings = {}
    for f in files:
        data = read_json(f)
        if data is None:
            continue
        scope = "image" if f.name == "trivy-image.json" else "libraries"
        for result in data.get("Results") or []:
            target = result.get("Target", "?")
            for v in result.get("Vulnerabilities") or []:
                vuln_id = v.get("VulnerabilityID", "?")
                pkg = v.get("PkgName", "?")
                installed = v.get("InstalledVersion", "?")
                severity = v.get("Severity", "?")
                fixed = v.get("FixedVersion") or "no fix"
                key = f"{scope}|{vuln_id}|{pkg}|{installed}"
                findings[key] = (
                    f"{severity:<8} {vuln_id}  {pkg} {installed} -> {fixed}  ({scope}: {target})"
                )
    return findings


def gitleaks_findings(root):
    data = read_json(root / "gitleaks" / "gitleaks.json")
    if data is None:
        return None
    findings = {}
    for f in data or []:
        rule = f.get("RuleID", "?")
        path = f.get("File", "?")
        line = f.get("StartLine", "?")
        key = f.get("Fingerprint") or f"{rule}|{path}|{line}"
        findings[key] = f"{rule}  {path}:{line}"
    return findings


TOOLS = [
    ("Semgrep (code)", semgrep_findings),
    ("Trivy (libraries and base image)", trivy_findings),
    ("gitleaks (secrets)", gitleaks_findings),
]


def compare(old, new):
    return {
        "new": sorted(v for k, v in new.items() if k not in old),
        "persisting": sorted(v for k, v in new.items() if k in old),
        "fixed": sorted(v for k, v in old.items() if k not in new),
    }


def compare_repo(repo, args, workdir):
    runs = list_runs(repo, args.workflow, args.event, args.limit)
    if args.new and args.old:
        new_id, old_id = args.new, args.old
    else:
        if len(runs) < 2:
            raise RuntimeError(
                f"only {len(runs)} run(s) found for {args.workflow}"
                + (f" with event '{args.event}'" if args.event else "")
                + ": nothing to compare"
            )
        new_id, old_id = runs[0]["databaseId"], runs[1]["databaseId"]

    def when(run_id):
        for r in runs:
            if r["databaseId"] == run_id:
                return r["createdAt"]
        return "?"

    new_dir = download_artifacts(repo, new_id, workdir / repo.replace("/", "_") / "new")
    old_dir = download_artifacts(repo, old_id, workdir / repo.replace("/", "_") / "old")

    report = {
        "repo": repo,
        "new_run": {"id": new_id, "created_at": when(new_id)},
        "old_run": {"id": old_id, "created_at": when(old_id)},
        "tools": {},
    }
    for name, extract in TOOLS:
        new_f = extract_or_none(new_dir, extract)
        old_f = extract_or_none(old_dir, extract)
        if new_f is None or old_f is None:
            report["tools"][name] = {
                "unavailable": (
                    "report missing in the newer run" if new_f is None
                    else "report missing in the older run"
                )
                + " (run from before the artifacts were added, or artifacts expired)"
            }
            continue
        report["tools"][name] = compare(old_f, new_f)
    return report


def extract_or_none(root, extract):
    return None if root is None else extract(root)


def print_report(report):
    print(f"\n=== {report['repo']}")
    print(f"    new: run {report['new_run']['id']} ({report['new_run']['created_at']})")
    print(f"    old: run {report['old_run']['id']} ({report['old_run']['created_at']})")
    for name, data in report["tools"].items():
        print(f"\n  -- {name}")
        if "unavailable" in data:
            print(f"     no comparison: {data['unavailable']}")
            continue
        print(
            f"     new {len(data['new'])}  |  still there {len(data['persisting'])}"
            f"  |  fixed {len(data['fixed'])}"
        )
        for label, items in (("NEW", data["new"]), ("FIXED", data["fixed"])):
            for item in items:
                print(f"     {label:<6} {item}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", action="append", required=True, metavar="OWNER/REPO",
                        help="repository to compare; repeat for several repositories")
    parser.add_argument("--workflow", default=DEFAULT_WORKFLOW,
                        help=f"workflow file of the caller repo (default: {DEFAULT_WORKFLOW})")
    parser.add_argument("--event", default="schedule",
                        help="only runs triggered by this event (default: schedule; '' for any)")
    parser.add_argument("--new", type=int, help="run id of the newer run (default: the most recent)")
    parser.add_argument("--old", type=int, help="run id of the older run (default: the one before)")
    parser.add_argument("--limit", type=int, default=30, help="how many runs to look through (default: 30)")
    parser.add_argument("--json", action="store_true", help="print the comparison as JSON")
    parser.add_argument("--keep", metavar="DIR", help="keep the downloaded artifacts in DIR")
    args = parser.parse_args()

    if bool(args.new) != bool(args.old):
        parser.error("--new and --old go together")
    if len(args.repo) > 1 and args.new:
        parser.error("--new/--old apply to a single repository")
    if shutil.which("gh") is None:
        parser.error("the gh CLI is required")

    workdir = Path(args.keep) if args.keep else Path(tempfile.mkdtemp(prefix="security-compare-"))
    reports, failures = [], []
    try:
        for repo in args.repo:
            try:
                reports.append(compare_repo(repo, args, workdir))
            except RuntimeError as exc:
                failures.append({"repo": repo, "error": str(exc)})
    finally:
        if not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)

    if args.json:
        json.dump({"comparisons": reports, "failures": failures}, sys.stdout, indent=2)
        print()
    else:
        for report in reports:
            print_report(report)
        for failure in failures:
            print(f"\n=== {failure['repo']}\n    skipped: {failure['error']}")
    return 1 if failures and not reports else 0


if __name__ == "__main__":
    sys.exit(main())
