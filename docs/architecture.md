# Architecture and design decisions

The application turns a public HTTP/HTTPS target into saved, attributable
intelligence and an explainable assessment. Job completion, source availability,
analysis freshness, and risk are recorded separately.

```mermaid
flowchart TD
    A[Analyst dashboard] --> B[FastAPI: normalize target and validate public input]
    B -->|Save request and return HTTP 202| C[(SQLite WAL: queue, checkpoints, evidence)]
    C --> D[Two bounded worker threads in one server process]
    D --> E[Cloudflare DNS: hostname A/AAAA and domain context]
    E --> F[Associate public IPs; exclude private and unrelated manual IPs]
    F --> G[AbuseIPDB checks: at most five associated IPs]
    D --> H[VirusTotal existing report and Google Safe Browsing]
    D --> I[RDAP registration and crt.sh certificate log records]
    D --> J[Optional fresh VT/URLScan submissions with explicit opt-in]
    G --> K[Source envelopes and checkpoints]
    H --> K
    I --> K
    J --> K
    K --> L[Freshness and scoring coverage]
    L --> M[Versioned heuristic score, contributions, and abstention]
    M --> C
    C --> N[Dashboard history, progress, and evidence cards]
    C --> O[Saved-evidence correlation graph and exact history matches]
    C --> P[Escaped HTML/JSON reports and snapshot SHA-256]
    P --> Q[Offline evaluation with frozen labels, splits, and threshold]
```

The diagram shows dependencies, not independent parallel provider tasks. Within
each worker, provider requests run synchronously in sequence. Two investigations
can run concurrently; the pending queue is capped at 50. A file lock permits one
owning server process per database. This is a bounded local worker design.

## Request and lifecycle

`targets.py` normalizes HTTP/HTTPS URLs, domain suffixes, IDNA names, and public
IP inputs. `main.py` persists the request and URLScan visibility before execution.
A UUID idempotency key can reuse an identical submission after a connection
failure. Workers claim jobs atomically and save collector checkpoints in SQLite.

Lifecycle states are queued, running, completed, failed, and interrupted. A
completed job can have incomplete source or scoring evidence. Queued work can
resume after restart; previously running jobs become interrupted rather than
silently replaying an action that might already have submitted a third-party
scan. Shutdown keeps database ownership until its workers have stopped.

SQLite WAL and per-operation connections keep this setup easy to run locally.
The single-owner lock and bounded queue constrain concurrency. A multi-host
deployment would need a different coordination/storage design and shared quotas.

## Evidence, scope, and freshness

Every collector returns its source, collection time, status, structured data, and
a safe error. Requests have connect/read timeouts; these are not complete-job
deadlines. Failure isolation keeps other evidence available. crt.sh GET gateway
errors have one delayed retry; fresh submissions are never replayed by that
retry. RDAP has a documented fixed DENIC fallback for `.de` routing 404s.

IP reputation influences the target score only for actual public hostname/IP
associations. Extra manually supplied IPs stay separate. Omitted IPs and failed
resolution make coverage incomplete. Shared infrastructure is context, not
proof of ownership or a phishing campaign.

Model `heuristic-1.1` records positive score contributions and a 30-day
VirusTotal analysis-age policy. Old positive findings retain warning points;
old/unknown negative findings leave current scoring coverage incomplete. An
otherwise low assessment abstains as INCONCLUSIVE when a scoring check is
missing. The threshold and freshness policy are uncalibrated rules.

## Saved analysis and exports

`correlation.py` derives bounded graphs from saved DNS/CT/IP evidence and compares
exact public-IP/CT-entry matches with up to 200 other completed investigations.
It adds no score points. CT entries are historical log observations, not live TLS
handshakes, fingerprints, or proof of certificate use by the target.

`reports.py` reads a saved snapshot. Exports do not call providers, recalculate
old scores, or update stored evidence. HTML values are escaped and inventory
values defanged. SHA-256 fingerprints cover canonical saved JSON; they verify
consistency with a known digest, not authenticity or correctness of provider data.

## Reproducibility and demo boundary

The offline evaluator reads frozen JSON reports and external labels. It validates
snapshot fingerprints and scoring versions, retains abstentions, and reports
coverage alongside decided-case metrics. The pilot plan separates domains and
freezes a threshold before collecting test evidence. Public feed labels may
overlap provider intelligence; reference-set results have explicit limitations.

`demo_app.py` uses the real dashboard, report renderer, correlation code, scorer,
and storage with invented, marked evidence. Its separate database is owned by
the demo command. Write endpoints and provider traffic are blocked. Synthetic
markers survive export and prevent the evaluator from accepting demo snapshots
as a real labeled benchmark. Demo timestamps and associations are fictional.

Docker packages one server process with non-root execution and persistent local
history. CI exercises Windows/Linux tests, image builds, and restart persistence.
Authentication, public hosting, automatic campaign attribution, content crawling,
and a learned detection model are outside the implemented scope.
