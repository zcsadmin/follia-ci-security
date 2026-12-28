#!/usr/bin/env python3
"""Warn when a repository stops running its pipelines.

On aip-generative-ai-webservice no workflow ran between 30/10/2026 and 22/12/2026:
no tests on the pull requests, no deploys, no tagged builds, and the environments
kept serving the October build. Nobody noticed for 53 days, because a repository
whose Actions are stuck cannot notice it by itself. This check therefore lives
*outside* the repositories it watches.

Two things are checked, and they catch different failures:

  stale   the last run is older than --stale-days. Every repository that calls the
          security scan has a Monday cron, so one run a week is guaranteed: going
          past nine days means the schedule itself is not firing.

  silent  the repository was pushed to within --silent-days but no run started in
          that window. This is the shape the outage actually had — commits kept
          arriving while nothing ran — and, unlike a plain staleness threshold, it
          does not fire on a repository that is simply quiet over the holidays.

One issue per repository is kept open in this repository, assigned to --assignee,
so GitHub sends the mail: a failed workflow only notifies whoever last touched the
cron line. The issue is updated instead of duplicated while the problem lasts, and
closed on its own when the runs come back.

Usage:
    scripts/check-repo-activity.py --dry-run          # prints, changes nothing
    scripts/check-repo-activity.py --assignee c.cavina

Needs the `gh` CLI and two tokens, which are not interchangeable:

  ORG_READ_TOKEN  reads the runs of the watched repositories. The workflow's own
                  GITHUB_TOKEN only reaches the repository it runs in, so this one
                  has to come from a secret.
  ISSUE_TOKEN     opens, updates and closes the issues in this repository. The
                  workflow's GITHUB_TOKEN is enough, and a read-only ORG_READ_TOKEN
                  would not be.

Run by hand, both fall back to whatever `gh auth` already has.
"""

import argparse
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

WATCHER_REPO = "zcsadmin/follia-ci-security"
CALLER_WORKFLOW = ".github/workflows/on-pr_security-scan.yml"
ISSUE_LABEL = "pipeline-ferma"
MARKER = "<!-- check-repo-activity -->"


# Due token distinti e non intercambiabili: leggere i run degli altri repository
# dell'organizzazione richiede un token che li raggiunga, mentre aprire le issue si
# fa in questo repository, dove basta il GITHUB_TOKEN del workflow. Un token di sola
# lettura non puo' aprire issue, e uno con i permessi per aprirle non deve girare
# per tutto il resto.
READ_TOKEN = os.environ.get("ORG_READ_TOKEN") or os.environ.get("GH_TOKEN")
ISSUE_TOKEN = os.environ.get("ISSUE_TOKEN") or os.environ.get("GITHUB_TOKEN") or READ_TOKEN


def gh(args, token=None, check=True):
    env = {**os.environ}
    if token:
        env["GH_TOKEN"] = token
        env.pop("GITHUB_TOKEN", None)
    result = subprocess.run(
        ["gh", *args], capture_output=True, text=True, check=False, env=env
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args)} failed: {result.stderr.strip()}")
    return result


def api(path, jq=None, paginate=False, check=True):
    args = ["api", path]
    if paginate:
        args.append("--paginate")
    if jq:
        args += ["--jq", jq]
    return gh(args, token=READ_TOKEN, check=check)


def issue_api(path, jq=None, check=True):
    args = ["api", path]
    if jq:
        args += ["--jq", jq]
    return gh(args, token=ISSUE_TOKEN, check=check)


def parse_time(value):
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def find_watched_repos(org):
    """Every repository of the org that calls the security scan."""
    out = api(f"/orgs/{org}/repos?per_page=100", jq=".[].name", paginate=True).stdout
    names = [n for n in out.splitlines() if n]
    watched = []
    for name in names:
        result = api(
            f"/repos/{org}/{name}/actions/workflows",
            jq=f'[.workflows[] | select(.path == "{CALLER_WORKFLOW}")] | length',
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip() not in ("", "0"):
            watched.append(f"{org}/{name}")
    return watched


def inspect(repo, now, stale_days, silent_days):
    """Returns (problem, detail) — problem is None when the repository is fine."""
    runs = api(
        f"/repos/{repo}/actions/runs?per_page=1",
        jq='.workflow_runs[0] | "\\(.created_at)|\\(.name)"',
        check=False,
    )
    last_run = None
    last_name = ""
    if runs.returncode == 0 and "|" in runs.stdout:
        created, _, last_name = runs.stdout.strip().partition("|")
        last_run = parse_time(created)

    meta = api(f"/repos/{repo}", jq=".pushed_at", check=False)
    pushed = parse_time(meta.stdout.strip()) if meta.returncode == 0 else None

    if last_run is None:
        return "stale", "non risulta nessun run in questo repository"

    age = (now - last_run).days
    if age >= stale_days:
        return (
            "stale",
            f"l'ultimo run è di **{age} giorni** fa "
            f"({last_run:%d/%m/%Y %H:%M} UTC, «{last_name}»), oltre la soglia di {stale_days}. "
            "Ogni repository che chiama la scansione ha un cron del lunedì, "
            "quindi un run a settimana è garantito: superare questa soglia "
            "significa che nemmeno lo schedule sta partendo.",
        )

    if pushed and (now - pushed).days < silent_days and last_run < pushed - timedelta(days=silent_days):
        return (
            "silent",
            f"il repository ha ricevuto push fino al {pushed:%d/%m/%Y %H:%M} UTC, "
            f"ma l'ultimo run è del {last_run:%d/%m/%Y %H:%M} UTC. "
            "Arrivano eventi e non parte niente: è la forma che aveva il guasto di "
            "aip-generative-ai-webservice.",
        )

    return None, f"ultimo run {age} giorni fa"


def open_issues(assignee=None):
    """The issues this check has already opened, by watched repository."""
    out = issue_api(
        f"/repos/{WATCHER_REPO}/issues?state=open&labels={ISSUE_LABEL}&per_page=100",
        jq='.[] | "\\(.number)|\\(.title)"',
        check=False,
    ).stdout
    found = {}
    for line in out.splitlines():
        number, _, title = line.partition("|")
        # titolo: "Pipeline ferme su <owner>/<repo>"
        repo = title.rsplit(" su ", 1)[-1].strip()
        if repo:
            found[repo] = int(number)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--org", default="zcsadmin")
    parser.add_argument("--repo", action="append", metavar="OWNER/REPO",
                        help="watch these repositories instead of discovering them")
    parser.add_argument("--stale-days", type=int, default=9,
                        help="warn when the last run is this old (default: 9, the weekly scan plus slack)")
    parser.add_argument("--silent-days", type=int, default=3,
                        help="window used to spot pushes that started no run (default: 3)")
    parser.add_argument("--assignee", help="GitHub login the issue is assigned to, so GitHub mails them")
    parser.add_argument("--dry-run", action="store_true", help="print the outcome without touching any issue")
    args = parser.parse_args()

    now = datetime.now(timezone.utc)
    repos = args.repo or find_watched_repos(args.org)
    if not repos:
        print("No repository calls the security scan: nothing to watch.", file=sys.stderr)
        return 1
    print(f"{len(repos)} repository sorvegliati, {now:%d/%m/%Y %H:%M} UTC\n")

    existing = {} if args.dry_run else open_issues()
    problems = {}
    for repo in sorted(repos):
        problem, detail = inspect(repo, now, args.stale_days, args.silent_days)
        mark = {"stale": "FERMO ", "silent": "SILENTE"}.get(problem, "ok     ")
        print(f"  {mark} {repo:<40} {detail if problem else detail}")
        if problem:
            problems[repo] = (problem, detail)

    if args.dry_run:
        print(f"\n{len(problems)} da segnalare (dry-run: nessuna issue toccata).")
        return 0

    for repo, (problem, detail) in problems.items():
        body = (
            f"{MARKER}\n\n"
            f"Le pipeline di [`{repo}`](https://github.com/{repo}/actions) non stanno girando.\n\n"
            f"{detail}\n\n"
            "**Perché importa.** Finché resta così, su quel repository non girano i test delle "
            "pull request, non partono i deploy e non viene eseguita la scansione di sicurezza "
            "del lunedì: le modifiche si accumulano senza controlli e gli ambienti continuano a "
            "servire l'ultima build riuscita.\n\n"
            "**Da controllare.** Che le Actions siano abilitate nelle impostazioni del "
            "repository, che il repository rientri nella policy Actions dell'organizzazione, e "
            "che i file dei workflow sul branch di default siano validi.\n\n"
            "Questa issue viene aggiornata finché il problema dura e chiusa da sola quando i run "
            f"riprendono. Aperta da `scripts/check-repo-activity.py` (AP-6020).\n\n"
            f"Ultimo controllo: {now:%d/%m/%Y %H:%M} UTC."
        )
        number = existing.get(repo)
        if number:
            gh(["issue", "comment", str(number), "--repo", WATCHER_REPO, "--body", body], token=ISSUE_TOKEN)
            print(f"\naggiornata issue #{number} per {repo}")
        else:
            cmd = ["issue", "create", "--repo", WATCHER_REPO,
                   "--title", f"Pipeline ferme su {repo}",
                   "--body", body, "--label", ISSUE_LABEL]
            if args.assignee:
                cmd += ["--assignee", args.assignee]
            created = gh(cmd, token=ISSUE_TOKEN)
            print(f"\naperta issue per {repo}: {created.stdout.strip()}")

    for repo, number in existing.items():
        if repo not in problems:
            gh(["issue", "close", str(number), "--repo", WATCHER_REPO,
                "--comment", f"{MARKER}\n\nI run di `{repo}` sono ripresi: chiusa automaticamente."],
               token=ISSUE_TOKEN)
            print(f"\nchiusa issue #{number}: {repo} è tornato a girare")

    print(f"\n{len(problems)} repository da segnalare su {len(repos)}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
