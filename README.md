# follia-ci-security

Reusable GitHub Actions workflow that runs security checks on Follia microservices. It is
**report-only**: findings never fail a job, they are listed in the run summary.

| Tool | What it checks |
|---|---|
| [Semgrep](https://semgrep.dev) CE | the code, with the public rulesets of each language, OWASP Top 10, the shared rules in `rules/` and the service's own rules in `.semgrep/` |
| [Trivy](https://trivy.dev) | known CVEs in the libraries (`pom.xml`, `requirements.txt`, `package-lock.json`, ...) and in the base image of the Dockerfile |
| [gitleaks](https://github.com/gitleaks/gitleaks) | secrets committed to git, always redacted in the output |

On a pull request Semgrep and gitleaks report only what the PR introduces (Semgrep also
re-reports existing lines the PR modifies). On any other event (weekly schedule, manual run)
the whole repository is scanned, so new CVEs in unchanged code show up too.

## Usage

Copy [`examples/on-pr_security-scan.yml`](examples/on-pr_security-scan.yml) to
`.github/workflows/on-pr_security-scan.yml` in the service repo and set the inputs:

| Input | Default | Description |
|---|---|---|
| `languages` | (required) | comma-separated: `java`, `python`, `typescript` (`javascript` is an alias) |
| `dockerfile` | `.build/dockerfiles/Dockerfile` | Dockerfile used to find the base image |
| `target-stage` | `dist` | stage that runs in production; if no stage has this name, the last `FROM` is used. A stage built `FROM` another stage is followed to the real image |
| `rules-ref` | `v1` | ref of this repo the shared rules are taken from; keep it equal to the ref after `@` in `uses:` |

## Python services with a generated `requirements.txt`

Where `requirements.txt` is generated from `requirements.base.txt` and not committed, the
workflow scans `requirements.base.txt` instead. Trivy can only match CVEs against **pinned**
versions (`package==1.2.3`): unpinned dependencies are not checked.

## Reports and comparison between runs

Every run uploads the full reports as artifacts, kept for 90 days:

| Artifact | Files |
|---|---|
| `semgrep` | `semgrep.json` |
| `trivy` | `trivy-libraries.json`, `trivy-image.json` |
| `gitleaks` | `gitleaks.json` |

The job summary stays the quick way to read a single run, but GitHub does not expose
summaries through its API: the artifacts are what makes the results readable from outside
the run page, and comparable between runs. Trivy is run once, in JSON, and the table of the
summary is rendered from that JSON with `trivy convert`.

Since every run reports the whole state of the repository, telling a finding that appeared
last night from one that has been there for weeks needs two runs compared:

```
scripts/compare-runs.py --repo zcsadmin/agent-chat-server
```

It takes the last two **scheduled** runs (the Monday scan on `main`), downloads their
artifacts with `gh` and prints, per tool, what is new, what is still there and what is
fixed. Useful options:

| Option | Description |
|---|---|
| `--repo OWNER/REPO` | required, repeat it to go through several services in one go |
| `--new ID --old ID` | compare two specific runs instead of the last two |
| `--event ''` | include runs that are not scheduled (pull requests, manual) |
| `--workflow FILE` | caller workflow file, if it is not `on-pr_security-scan.yml` |
| `--json` | machine-readable output |

A finding is the same finding across runs when: Semgrep, same rule, file and matched code
(not the line number, which shifts whenever a line is added above); Trivy, same CVE,
package and installed version; gitleaks, same fingerprint. Runs older than this feature
have no Trivy or gitleaks artifact, and the script says so instead of reporting everything
as new.

## Exceptions

- Semgrep: `// nosemgrep: <rule-id>` (or `# nosemgrep: <rule-id>`) on the line, with a comment
  explaining why.
- gitleaks: the finding's fingerprint in `.gitleaksignore`, in the root of the repository, with a
  comment saying why. The fingerprint is `<path>:<rule-id>:<line>` with the path relative to the
  repository, the same both in this workflow and when gitleaks is run by hand from the root; read
  it from the `Fingerprint` field of the `gitleaks` artifact of a run.
- Trivy: the CVE id in `.trivyignore`, with a comment explaining why.

## Avviso quando un repo smette di far girare le pipeline

Su `aip-generative-ai-webservice` non è partito nessun workflow per 53 giorni e nessuno se
n'è accorto: niente test sulle pull request, niente deploy, e gli ambienti hanno continuato a
servire la build di due mesi prima. Il controllo che lo intercetta sta **qui e non dentro i
repo sorvegliati**, perché un repo con le Actions ferme non può accorgersi di sé stesso.

`scheduled_repo-activity-check.yml` gira ogni giorno alle 07:00 UTC e usa
`scripts/check-repo-activity.py`. I repo sorvegliati sono scoperti da solo: tutti quelli
dell'organizzazione che hanno `.github/workflows/on-pr_security-scan.yml`, così non c'è una
lista da tenere allineata a mano.

Due controlli, che intercettano guasti diversi:

| Controllo | Quando scatta | Perché |
|---|---|---|
| `stale` | l'ultimo run è più vecchio di 9 giorni | ogni repo chiamante ha il cron del lunedì, quindi un run a settimana è garantito: oltre quella soglia non sta partendo nemmeno lo schedule |
| `silent` | ci sono stati push negli ultimi 3 giorni ma nessun run | è la forma che aveva il guasto vero, eventi che arrivano e niente che parte, e non scatta su un repo semplicemente fermo |

L'avviso è una **issue in questo repo**, con la label `pipeline-ferma`, assegnata a chi deve
riceverlo: la mail la manda GitHub. Un workflow che fallisce notifica solo chi ha toccato per
ultimo la riga del cron, ed è il motivo per cui quella strada non è stata usata. La issue
viene aggiornata invece che duplicata finché il problema dura, e si chiude da sola quando i
run riprendono.

### Il segreto che serve

Il workflow ha bisogno di **`ORG_READ_TOKEN`**, un segreto di questo repo con accesso in
lettura alle Actions e ai metadati dei repo dell'organizzazione: il `GITHUB_TOKEN` del
workflow raggiunge solo il repo in cui gira. Basta un token a granularità fine con `Actions:
read` e `Metadata: read` sui repo dell'organizzazione. Le issue le apre invece il
`GITHUB_TOKEN`, che qui ha `issues: write`: un token di sola lettura non potrebbe.

Se `ORG_READ_TOKEN` manca, il workflow **fallisce** invece di proseguire: un controllo che
dice che va tutto bene perché non riesce a leggere niente sarebbe peggio di nessun controllo.

### Provarlo a mano

```
scripts/check-repo-activity.py --dry-run                      # stampa e non tocca nessuna issue
scripts/check-repo-activity.py --repo zcsadmin/<repo> --stale-days 0 --dry-run
```

Con `--dry-run` non apre, non aggiorna e non chiude niente. Da GitHub si lancia con
*Run workflow* e la casella *dry-run*.

## Shared rules

`rules/<language>/*.yml` are Semgrep rules for patterns specific to our code, applied to every
service of that language. Rules useful to a single service belong in that service's `.semgrep/`.

## Versions

Callers use the moving major tag `v1`. Changes that keep the inputs compatible are released
by tagging `v1.x.y` and moving `v1`; a breaking change to the inputs gets `v2`.
