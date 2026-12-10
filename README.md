# Phishing OSINT Investigator

A FastAPI application that enriches a public HTTP/HTTPS URL with URL reputation,
domain registration, DNS, certificate-transparency records, and associated IP
reputation. The dashboard displays evidence coverage alongside an explainable
rule-based assessment. Investigations run in background workers, with their
progress and evidence saved to a local SQLite database.

For a project walkthrough, start with the [architecture](docs/architecture.md),
[five-minute synthetic demo](docs/demo-guide.md), and
[interview notes and résumé drafts](docs/interview-notes.md). The demo is read-only
and uses invented, explicitly marked evidence without API calls.

After installing the Python dependencies using the steps below, run the demo:

```powershell
.\venv\Scripts\python.exe -m demo_app --output-dir tmp/interview-demo --port 8765
```

![Synthetic dashboard overview](docs/assets/demo-overview.jpg)

## Run locally

Requires Python 3.12+; the dependency versions are verified with Python 3.12.
From the project directory in PowerShell:

```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path -LiteralPath .env)) { Copy-Item .env.example .env }
# Edit .env and add your own API keys.
.\venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

If `.env` already exists, keep it rather than copying over it. Open
<http://127.0.0.1:8000>; API documentation is at <http://127.0.0.1:8000/docs>.
The server locates `.env` and static assets relative to the application directory.

The environment variables are listed in `.env.example`. DNS, RDAP and crt.sh do
not need keys; the other providers require their respective keys. Missing keys,
provider errors and rate limits appear as unavailable evidence. API availability,
account permissions and quotas can vary. Do not commit `.env`.

## Run with Docker and automated checks

With Docker Desktop running in Linux-container mode:

```powershell
if (-not (Test-Path -LiteralPath .env)) { Copy-Item .env.example .env }
docker compose up --build --detach --wait
```

Open <http://127.0.0.1:8000>. The container keeps history in a named volume;
`docker compose down` preserves that volume. Configure provider keys in `.env`
for live lookups. The build excludes credentials and local investigation data.

[Setup and CI details](docs/setup-and-ci.md) cover ports, persistence, dependency
pins, offline Linux tests, and restart smoke checks. The GitHub Actions workflow
defines Windows/Ubuntu tests and container verification for future pushes/PRs;
it does not deploy or publish images. A hosted run requires a later authorized
push. Docker and CI are independent of the live research datasets.

The [local release review](docs/release-review-2026-12-10.md) records verification
results, credential/dependency audit scope, and the remaining license/hosted-CI
decisions. No publication or deployment is performed by those checks.

## Saved investigations and background jobs

Enter a complete HTTP/HTTPS URL or a bare public domain such as `abc.xyz` or
`abc.xyz/login`. Inputs without a protocol default to HTTPS; include `http://`
when investigating an HTTP URL. Paths, query strings, and valid ports are
preserved. Private IP targets and embedded credentials remain rejected.

Clicking **Investigate** first saves a job and returns its UUID. Two local worker
threads process the durable SQLite queue; the browser does not hold open the
investigation request. The dashboard polls the selected job, shows processed
steps and collected source evidence, and lists saved investigations with status
filtering and pagination. Select an older investigation to reopen its evidence.
The selected ID is stored in the page URL, so refreshing or bookmarking that URL
reopens the same job without starting another scan. The server must keep running
for investigations to progress; closing the browser does not stop the server.

The database defaults to `data/investigations.sqlite3`, configured by
`PHISHING_OSINT_DB`. Relative paths use the project folder. The data directory,
SQLite database files, WAL/SHM sidecars and worker lock are ignored by Git.
The database contains investigated URLs (including query strings) and evidence;
keep it private. No API keys or raw exception messages are stored by the queue.
Do not share the database or use it concurrently through a cloud-synced folder.
For a backup, stop the server first, then copy the database to a private location.

Run **one Uvicorn process per database** (the default); do not use `--workers`.
A native file lock prevents two servers from owning the same queue. SQLite
transactions make job admission and worker claims atomic. The active queue is
limited to 50 queued/running jobs; additional requests return HTTP 429 with a
`Retry-After` header. Workers process existing queued jobs after startup.

| Job state | Meaning |
| --- | --- |
| `queued` | Saved and waiting for a worker |
| `running` | Being investigated; source checkpoints are persisted |
| `completed` | Pipeline finished and result saved; evidence may still be partial |
| `failed` | Unexpected pipeline failure; saved checkpoints remain available |
| `interrupted` | Server stopped before completion; saved checkpoints remain available |

Job completion is distinct from source success and scoring coverage. A provider
timeout is recorded in the evidence and normally produces a completed job with
partial evidence. Progress counts processed stages, including unsuccessful or
deliberately skipped checks.

On graceful shutdown, workers stop at the next source checkpoint and do not
claim more work. Shutdown can wait for in-flight provider calls. After a crash,
previously running jobs are marked interrupted on startup. They are **not**
automatically resubmitted, because a fresh scan might already have been sent
before the crash. Queued jobs remain queued and can run after restart. URLScan
visibility is captured when each job is queued, so later configuration changes
do not silently alter the visibility of a previously accepted submission.
Refreshing a saved investigation only reads stored evidence; it never re-runs
providers. To investigate again, deliberately submit a new job.

## Investigation workflow

1. Validate and normalize the URL, remove fragments, reject embedded credentials,
   and extract the hostname and registered domain using a bundled Public Suffix
   List snapshot. For example, `login.example.co.uk:8443` yields the hostname
   `login.example.co.uk` and registered domain `example.co.uk`.
2. Query A/AAAA records for the target hostname and MX/NS/TXT records for its
   registered domain. Filter DNS answers by record type; CNAME entries do not
   become IP addresses. Failed record queries remain unknown, rather than empty.
3. Investigate up to five associated public IPs. Return all resolved public IPs,
   explicitly identify omitted and non-public addresses, and mark incomplete
   coverage. An IP literal is investigated directly without domain-only queries.
4. Collect URL reputation, domain registration and certificate records. Each
   source returns the same envelope: `source`, `status`, `collected_at`, `data`,
   and `error`. Statuses are `completed`, `partial`, `pending`, `error`, or
   `skipped`. Errors have a stable `code` and a safe `message`.
5. Assess available evidence and display source and scoring coverage separately.
   An unrelated manually supplied IP is displayed separately and never contributes
   to the target's score. A matching manual IP reuses the associated check.

DNS association is a snapshot from the queried resolver, not proof of ownership
or campaign membership. Shared infrastructure can affect IP reputation. The
evidence graph and exact-match history comparisons below provide review leads;
automatic campaign attribution is not implemented.

## Evidence correlation

Each saved investigation has an interactive native SVG graph. Select a node to
inspect its value, recorded evidence, timestamp, reputation or certificate-log
details. Use **Browse evidence relationships** for a keyboard-accessible list of
links and their explanations. Filters focus on IP associations or certificate
records. Dashed lines are contextual links, such as an additional manual IP.
**Refresh comparisons** rereads saved data without calling providers.

The graph distinguishes:

| Relationship | What it establishes |
| --- | --- |
| URL hostname | A host parsed from the submitted URL |
| Registered domain | The registered-domain value already saved with the investigation |
| DNS answer | A public IP returned for this hostname by the recorded DNS lookup |
| Additional IP input | Manually supplied context; this alone does not establish association |
| CT query record | A crt.sh entry returned by the recorded registered-domain query |
| Name in CT entry | A DNS name present in that saved certificate-log record |
| CT name match | A recorded name matches the target hostname; a wildcard matches one label |

Certificate Transparency evidence is historical. A log-name match does not prove
that a live server currently presents the certificate or that a TLS handshake
would validate. See [Certificate Transparency](https://certificate.transparency.dev/).
The crt.sh collector now retains up to 20 distinct entry IDs and up to 20 normalized
names per entry, prioritizing the latest `not_before` dates. Counts and truncation
flags remain explicit. These IDs identify crt.sh records, not SHA-256 certificate
fingerprints. Older saved investigations keep their original summaries; the graph
does not invent missing IDs or names or silently requery them.

Contextual rules connect URL-source warnings with an associated IP's abuse
reputation or recent domain registration, and identify agreement between the
two URL sources. Each finding names its source evidence and adds **zero** risk
points: existing scoring already counts these signals, and provider coverage can
overlap. The graph does not recalculate or overwrite a saved risk assessment.

**Related saved investigations** compares exact public IPs and exact crt.sh entry
IDs in up to the latest 200 other completed investigations. It shows the evidence
on both sides and links back to those investigations. Matches based only on an
unrelated manual IP, common issuer, or nameserver are excluded. A CT entry must
have a saved query domain and recorded names relevant to the investigation before
it can establish a cross-investigation match. IP comparisons use successful A/AAAA
answers (including successful records within a partial DNS result) or a public IP
literal. Failed DNS lookups do not create associations. These are review leads;
shared hosting, CDNs and multi-domain certificates can produce legitimate matches.
No time-overlap, common operator, or campaign membership is inferred.

`GET /investigations/{id}/correlation` returns deterministic nodes, edges, evidence
references, contextual findings, certificate coverage, related investigations,
and the comparison window. `include_related=false` skips the history comparison;
the dashboard uses this while jobs are running. Active graphs use saved source
checkpoints. The view is limited to 80 nodes and 160 edges, with omitted counts;
the saved source evidence remains available. References into `collectors` are
relative to the saved result, or `progress.collectors` for an unfinished job.
The API is read-only and responses use `Cache-Control: no-store`.

## Lookups and fresh submissions

Default investigations look up existing VirusTotal reports and query the other
reputation/public-record sources. They do **not** submit new VirusTotal or URLScan
scans. URLScan is explicitly skipped in this mode. Lookups still disclose the
target to the services being queried; this is not an offline investigation.

The dashboard checkbox, or `submit_scans: true`, enables fresh submissions to
VirusTotal and URLScan. These may cause third-party scanners to visit the target.
Fresh submissions require successful A and AAAA resolution (or a public IP
literal), at least one public address, and no observed non-public addresses.
This is a conservative eligibility check, not control over third-party resolvers.

URLScan visibility defaults to `private`, configurable with
`URLSCAN_VISIBILITY=private|unlisted|public`. Private scans require appropriate
provider permissions. A rejection never falls back to public visibility.
Public submissions can expose URLs; unlisted is not equivalent to private.
The dashboard shows configured visibility before enabling the checkbox.
Avoid submitting URLs containing confidential information or account tokens.

Every HTTP call has a 3.05-second connect timeout and an 8-second read timeout.
New scans are polled at most three times, with one second between polls. An
unfinished scan is returned as `pending`, never interpreted as a clean result.
Rate limits are returned immediately without automatic resubmission. Raw provider
error bodies and exceptions are not included in results, to avoid leaking secrets.
Provider requests run synchronously inside background workers; these per-request
timeouts are not a strict deadline for the whole investigation. Automatic
continuation of provider analyses that remain pending is not yet implemented.
The saved job can complete with a pending source and partial evidence. Do not repeatedly submit a new scan to
retrieve an older pending scan; its ID is retained in the source evidence.

## Scoring and limitations

This is an uncalibrated heuristic, **not a probability or a guarantee of safety**.

| Evidence | Points |
| --- | --- |
| VirusTotal malicious verdicts: 1–4 / 5–9 / 10+ | 15 / 25 / 40 |
| At least one VirusTotal suspicious verdict | 5 |
| Google Safe Browsing match | 30 |
| Worst successfully checked associated IP abuse score: 1–19 / 20–49 / 50+ | 5 / 10 / 15 |
| Domain registration age: under 30 / 30–89 days | 10 / 5 |

Scores are capped at 100. Labels are LOW (0–24), MEDIUM (25–49), HIGH (50–74),
and CRITICAL (75+). If any applicable scoring check is incomplete, a score below
25 is labeled **INCONCLUSIVE**, and the assessment is marked partial. Higher
positive findings retain their label with an explicit missing-evidence warning.
Partial IP lookups can contribute positive evidence but never complete coverage.
Unavailable domain age is missing evidence even if the RDAP request succeeded.

Model `heuristic-1.1` also checks VirusTotal analysis age. A successful lookup
can return an old report. Analyses older than **30 days**, with unknown/missing
dates, or invalid/future dates do not complete current scoring coverage. Their
positive verdicts retain the existing warning points; an otherwise low score
becomes INCONCLUSIVE. A newly submitted scan observed completing can establish
freshness without inventing a missing provider timestamp. Fresh scans remain
opt-in. The 30-day limit is an explicit, uncalibrated evidence-age policy, not a
measured detection boundary. Age is frozen at collection time and is shown
separately from request collection time in the dashboard and exported evidence.

RDAP HTTP 404 means registration data is unavailable through that route; it does
not establish that a domain is unregistered. After a `.de` routing 404, a fixed
DENIC RDAP endpoint is attempted. Missing registration dates remain unknown even
when registry data is retrieved. DNS NXDOMAIN is reported explicitly as a name
not existing at query time; it does not establish maliciousness. Historical
reputation remains available for review.

The [pilot evidence-quality review](docs/evidence-quality-review-2026-12-09.md)
records the observed gaps, the live registry-route check, and the policy's limits.

Missing MX records do not add points. Certificate and URLScan evidence are shown
but do not currently contribute to the score. Deliberately skipped URLScan
submissions and domain-only checks on IP literals are excluded from applicable
source coverage. Investigation status and scoring coverage are distinct: a
successful RDAP response can still lack a registration date needed for scoring.

Automatic campaign attribution is not implemented. Real-world detection accuracy
requires independent labels and evaluation using the protocol below. The dashboard uses
text-only rendering for untrusted values and permits screenshots only from the
known URLScan HTTPS origin. This local prototype has no authentication or global
quota management; bind it to localhost for development.

## API example

```powershell
$body = @{ url = 'https://example.com/'; submit_scans = $false } | ConvertTo-Json
$requestKey = [guid]::NewGuid().ToString()
$job = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/investigations `
  -ContentType 'application/json' -Headers @{ 'Idempotency-Key' = $requestKey } -Body $body
$job.id
Invoke-RestMethod -Uri "http://127.0.0.1:8000/investigations/$($job.id)"
Invoke-RestMethod -Uri 'http://127.0.0.1:8000/investigations?limit=10&offset=0'
```

`POST /investigations` returns HTTP 202 and a `Location` header. Its request accepts
the same `url`, optional public `ip`, and `submit_scans` fields. An optional UUID
`Idempotency-Key` header makes a retried identical request return the original
job; reusing the key with a different request returns HTTP 409. The dashboard
sends a new key for each deliberate submission. If a connection is lost during
creation, check history before submitting again.

`GET /investigations/{id}` returns job metadata, progress, saved source evidence,
and the final `result` when available. The result includes normalized target
details, `resolved_ips`, separate `manual_ip` evidence, coverage, score
contributions and seven collector results. `GET /investigations` returns summary
items, `total`, `limit` (1–100), and `offset` (0+); an optional `state` filter accepts
the lifecycle states listed above. Missing jobs return 404, invalid UUIDs and
requests return 422. Saved-investigation responses use `Cache-Control: no-store`.

The original `POST /investigate` remains as a **deprecated, synchronous,
unsaved** compatibility endpoint. Use `/investigations` for the saved workflow.

## Investigation reports

Open a saved investigation and use **View report**, **Download HTML**, or
**Download JSON**. HTML reports are self-contained, readable offline, and styled
for browser printing. They contain no scripts or external images/fonts. All
provider and target values are escaped as text. Indicator inventory values are
defanged for display (for example, `hxxps://example[.]com/`); original values remain
in the source evidence appendix and JSON export.

Reports include the executive assessment, job record and timestamps, observed
indicator inventory and relationships, saved score contributions, source
provenance and coverage, missing/pending/skipped checks, separate manually
supplied IP evidence, analyst follow-up, limitations, and saved source evidence.
Inventory entries are observations and context, not declarations of maliciousness.

Exporting reads a single saved snapshot. It does not rerun providers, change the
investigation, resubmit a URL, or recalculate an old score using current rules.
Completed jobs export final reports, including explicit partial-evidence labels
where applicable. Queued, running, failed, and interrupted jobs export clearly
marked **interim snapshots** with no final assessment. Re-export an active job
later to obtain its newer saved evidence.

The JSON report has `schema_version: "1.1"`, an export timestamp, executive
summary, indicators, evidence gaps, analyst follow-up, limitations, and the full
saved `investigation` object. Both formats include `snapshot_sha256`: SHA-256 of
the saved investigation serialized as UTF-8 JSON with sorted keys,
`ensure_ascii=False`, and compact separators `(',', ':')`. Export-only metadata
is excluded. The digest is stable for an unchanged snapshot; it is a fingerprint,
not a digital signature or verification that a provider's findings are correct.

Reports also include within-investigation relationships and contextual findings,
derived from the same snapshot using correlation version `1.0`. The stored
investigation and score remain unchanged. Cross-investigation comparisons stay
in the dashboard and are not embedded in a single-investigation report. The
snapshot fingerprint covers the saved investigation, not this derived analysis.

`GET /investigations/{id}/report?format=html|json` returns an attachment with a
UUID-based filename. `format` defaults to `html`; `download=false` previews it
inline. Missing investigations return 404; invalid IDs, formats, or boolean
parameters return 422. Responses use `Cache-Control: no-store` and `nosniff`;
HTML has a restrictive content security policy, also embedded for offline use.

```powershell
Invoke-WebRequest -Uri "http://127.0.0.1:8000/investigations/$($job.id)/report?format=html" `
  -OutFile "investigation-$($job.id).html"
Invoke-WebRequest -Uri "http://127.0.0.1:8000/investigations/$($job.id)/report?format=json" `
  -OutFile "investigation-$($job.id).json"
```

Exports can contain sensitive URL query strings and provider evidence. Keep them
private and review them before sharing. Neither format publishes the report to
an external service. There is no server-generated PDF in this milestone.

## Reproducible evaluation

The offline evaluator reads frozen JSON investigation exports and a labeled JSON
manifest. It does not contact providers, visit targets, change saved evidence,
recalculate scores, or submit scans. No new dependencies are required.

Try a **synthetic demonstration**, using a new output directory each time:

```powershell
.\venv\Scripts\python.exe -m evaluation --demo --output-dir tmp/evaluation-demo
```

This creates seven invented scenarios, runs them through the actual scoring
function, exports their snapshots, and writes `evaluation-summary.html` and
`evaluation-summary.json`. The cases deliberately include false positives,
false negatives, unavailable evidence, and an interrupted job. Their labels,
provider responses and durations are synthetic. **These results are pipeline
checks, not real-world accuracy or performance measurements.** The individual
snapshots and evaluation report carry synthetic markers. Marked demo snapshots
cannot be evaluated with a `kind: "labeled"` manifest. Existing synthetic input
folders are not silently overwritten.

To evaluate actual investigations:

1. Independently label phishing and benign cases and record the label source and
   timezone-aware labeling time. Do not use this application's verdict as ground
   truth. Avoid circular evaluation against the same provider verdicts the score
   consumes; disclose any unavoidable source dependence.
2. Collect investigations, retain their original JSON exports, and keep them in
   a private dataset directory, such as the Git-ignored `data/evaluation/reports/`.
   Prefer lookup-only mode unless fresh submissions are justified. Labels and
   evidence are point-in-time observations; document their temporal alignment.
3. Copy [the manifest template](evaluation/manifest.template.json) into the dataset
   directory as `manifest.json`. Replace every example field and case. Report
   paths must be relative JSON paths inside that manifest's directory. Required
   fields include the dataset ID, `kind` (`labeled` or `synthetic`), declared split
   (`validation` or `test`), case ID, report path, label (`phishing` or `benign`),
   label provenance, and labeling timestamp. The template alone is not a dataset.
4. Choose a threshold using a separate validation set, freeze it, then evaluate
   the test set. Keep related domains and campaigns out of both sets to reduce
   leakage. The declared split is metadata; the tool cannot verify independence
   or the correctness of your labels. It reports repeated domain/host groups.

```powershell
.\venv\Scripts\python.exe -m evaluation --manifest data/evaluation/manifest.json `
  --threshold 25 --output-dir data/evaluation/results
```

The default threshold is 25: an eligible saved score at or above it predicts
phishing; a lower score predicts benign. This is an evaluation decision rule,
not a probability or a calibrated optimal threshold. `INCONCLUSIVE` assessments
and jobs without a completed assessment always abstain, even if a different
threshold is selected. Positive findings retained with partial scoring evidence
remain eligible, and the report discloses how many decisions have partial scoring.

The report includes a confusion matrix **with an abstention column**, sample
counts, conditional metrics, end-to-end outcomes, and a per-case audit:

| Metric | Definition |
| --- | --- |
| Decision coverage | Decided cases / all cases |
| Precision on decided cases | TP / (TP + FP) |
| Recall on decided cases | TP / (TP + FN) |
| F1 on decided cases | 2TP / (2TP + FP + FN) |
| Accuracy on decided cases | (TP + TN) / decided cases |
| False-positive rate on decided benign cases | FP / (FP + TN) |
| End-to-end phishing detection rate | TP / all phishing cases, including abstentions |
| Correct resolution rate | (TP + TN) / all cases, including abstentions |

Undefined ratios are `null` in JSON and **Not defined** in HTML. Do not quote the
conditional metrics without coverage and abstention counts. Case audits contain
hostnames without investigated URL paths/query strings, labels and provenance,
scores, decisions, snapshot fingerprints, timestamps, and model versions. The
tool verifies snapshot fingerprints and rejects duplicate case IDs, investigation
IDs, exact target URLs, inconsistent scores/labels, and mixed scoring model
versions. Fingerprints establish snapshot consistency, not authenticity or label
correctness. Single-class and repeated-domain datasets receive explicit warnings.

New scores record `model_version: "heuristic-1.1"`, which adds the evidence-age
coverage rule. The original pilot remains recorded as `heuristic-1.0`.
Increment this version whenever weights, label boundaries, or missing-evidence
rules change. Snapshots without version metadata remain untouched and appear as `unrecorded`, with
a warning that their original scoring version cannot be verified. Evaluate
different versions separately. Evaluation output records the threshold, dataset
manifest fingerprint, sample counts, and the original snapshot fingerprints.

Recorded median and 95th-percentile durations use completed investigation
start/finish timestamps, grouped into lookup-only and fresh-submission modes.
They are not evaluation runtime, and synthetic timestamps are not performance
evidence. Record the environment, provider availability, quotas, sample selection,
class balance, and validation/test protocol before making comparative claims.

For a repeatability check, rerun `--manifest` against the same frozen files into
another output directory. Metrics and audits should match; only the evaluation
export timestamp changes. The evaluator writes summaries separately and refuses
to overwrite an input manifest/report. It does not automatically tune thresholds
or establish detection accuracy without independent labels.

For interviews, you can demonstrate the integrated collection, durable worker
queue, provenance graph, explainable assessment, safe reports, and reproducible
evaluation workflow. Add an accuracy or speed claim to your résumé only after
measuring it with a documented, representative dataset; include the case count,
coverage, operating threshold, model version, and important limitations.

## Public-dataset pilot

The pilot workflow fixes published labels before making provider requests,
separates validation and test cases, freezes a threshold before collecting test
evidence, and preserves failed/inconclusive investigations for evaluation.
It currently accepts 4–40 cases with one URL per registered domain/IP and known
campaign. Both classes must have at least two cases. Its class-balanced split is
deterministic for a given seed and independent of input order or provider scores.

See [the pilot guide](docs/pilot-evaluation.md) for reproducible commands,
candidate-label fields, collection/resume behavior, and source attribution.
The [first pilot record](docs/pilot-results-2026-12-09.md) documents observed
outcomes. All target lists, snapshots, and raw dataset files stay under ignored
`data/` or `tmp/` directories.

The public-data importer uses UCI PhiUSIIL's published **historical** labels.
Labels are external to this application's scoring, but their sources may overlap
provider intelligence; they have not been independently re-verified today.
Historical labels and current reputation lookups describe different times.
This small pilot demonstrates measurement and exposes gaps; it does not establish
representative detection accuracy.

The [recent-feed/reference evaluation](docs/recent-evaluation.md) documents a
larger 40-case sample for model `heuristic-1.1`, using recent verified PhishTank
labels and official agency references, with prior-pilot domains excluded. Its
restricted benign class and possible shared intelligence sources limit
generalization. Source bytes, dates, and fingerprints remain in ignored local
storage; source labels are fixed before collection.

## Live integration audit

Run this opt-in check separately from the offline tests. It uses configured keys
and API quota to investigate the fixed public target `https://example.com/` in
lookup-only mode. Install `requirements-dev.txt` for the local TestClient first.
Use a new output directory:

```powershell
.\venv\Scripts\python.exe -m diagnostics --output-dir tmp/live-audit
```

The command creates an isolated SQLite database, saved HTML/JSON investigation
reports, and `audit-summary.json`. The summary records HTTP status, timing, source
errors, key-presence booleans, and verification checks. It excludes credentials,
authenticated request URLs, request bodies, and raw response bodies. Full saved
evidence remains in the local investigation reports. `tmp/` is Git-ignored.

The audit verifies export fingerprints, preservation of the saved snapshot after
a restart, and that exports/restart make no provider requests. Fresh submissions
are blocked; URLScan is expected to be skipped, so its key and fresh-scan workflow
are not validated. Exit codes: `0` all checks and applicable sources succeeded,
`1` partial evidence or a failed check, `2` the audit could not finish. An existing
output directory is never overwritten.

crt.sh lookups retry HTTP 502/503/504 once after one second. Persistent failures
stay explicit in saved evidence and reports. This retry applies only to the
crt.sh GET request; rate limits, access errors, timeouts, and fresh submissions
are not retried. Request timeouts are socket connect/read limits, not a strict
deadline for the complete investigation.

See the [2026-12-09 integration audit](docs/integration-audit-2026-12-09.md) for
observed results and their limits. A successful lookup audit establishes neither
real-world detection accuracy nor continuous provider availability.

## Verification

```powershell
.\venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\venv\Scripts\python.exe -m pytest -q
.\venv\Scripts\python.exe -m pip check
node --check static/app.js
node --check static/correlation.js
```

Tests block live provider HTTP requests and use fixtures for URL normalization,
compound suffixes, IPv4/IPv6 association, unrelated manual IPs, provider failures,
partial DNS, missing credentials, rate limits, pending analyses, and score
thresholds. They require no real keys and publish no URLs. Node.js is optional
for the JavaScript syntax check. Tests do not establish live-provider availability
or detection accuracy against a real-world dataset.

Queue tests also cover concurrent admission and claims, idempotency, queue
overload, restart persistence, interrupted checkpoints, lifecycle ownership,
background provider failures, and history pagination. If the system temporary
directory is restricted, run pytest with `--basetemp` pointing to a **new,
disposable** directory under `tmp/`; pytest may clear that directory on reuse.

Report tests verify attachment/preview headers, snapshot fingerprints, saved-score
preservation, manual-IP separation, interim snapshots, Unicode, HTML escaping,
pending evidence, and read-only export behavior without invoking providers.

Correlation tests cover provenance, manual-IP separation, DNS failure handling,
IPv6 normalization, conservative wildcard-name comparisons, certificate sampling,
exact history matches, exclusion of shared-issuer matches, graph bounds, and
preservation of stored evidence and scoring.

Evaluation tests cover confusion matrices, abstentions, zero denominators,
threshold changes, snapshot integrity, duplicate rejection, model-version
separation, safe input paths, synthetic labeling, recorded timing summaries,
HTML escaping, repeatable CLI execution, and preservation of frozen inputs.

Diagnostic tests exercise real collectors through the saved worker/report
workflow with mocked HTTP responses. They cover successful lookups, gateway
retries, persistent errors, timeouts, rate limits, malformed responses, export
integrity, restart persistence, blocked submissions, and output preservation.

Provider behavior references:
[VirusTotal analysis states](https://docs.virustotal.com/reference/analyses-object),
[URLScan API practices](https://docs.urlscan.io/pages/api-best-practices),
[URLScan visibility](https://docs.urlscan.io/pages/visibility),
[Cloudflare DNS JSON](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/),
[tldextract](https://github.com/john-kurkowski/tldextract),
[Requests timeouts and exceptions](https://requests.readthedocs.io/en/latest/user/quickstart/#timeouts).
