# Live integration audit — 2026-12-09

Scope: one public target, `https://example.com/`, using existing intelligence
lookups. Fresh VirusTotal and URLScan submissions remained disabled. Requests
used the configured local keys without printing or committing their values.
This is an integration check, not a labeled detection benchmark.

## Observations

The initial lookup completed all six applicable sources. A subsequent run of the
repeatable audit reproduced the crt.sh issue as **HTTP 502**; the other five
applicable sources succeeded. The final run after adding a bounded gateway retry
completed all six applicable sources:

| Source | Reproduction run | Final run |
| --- | --- | --- |
| Cloudflare DNS | Completed | Completed |
| AbuseIPDB, DNS-associated IPs | Completed | Completed |
| VirusTotal, existing URL report | Completed | Completed |
| Google Safe Browsing, threat lookup | Completed | Completed |
| Domain registration via RDAP | Completed | Completed |
| crt.sh, certificate-transparency records | HTTP 502 | Completed |
| URLScan | Skipped, submissions disabled | Skipped, submissions disabled |

The final run received HTTP 200 from crt.sh on its first attempt. It does **not**
demonstrate a live retry recovery. The changing responses are consistent with an
intermittent gateway/service-path problem; its upstream cause is unconfirmed.

## Changes and verification

- Added `python -m diagnostics --output-dir NEW_DIRECTORY` to reproduce the audit
  with an isolated database and safe request metadata.
- Added one delayed retry for crt.sh GET responses with HTTP 502, 503, or 504.
  Repeated errors remain failures. Other collectors and submissions retain
  their existing request behavior.
- Verified saved JSON exports match their investigation snapshots, both report
  formats include the snapshot fingerprint, and restart preserves evidence.
  Report exports and restart made no additional provider requests, including
  during the run with a crt.sh failure.
- Verified timeout, rate-limit, gateway-error, and malformed-response handling
  through mocked provider HTTP and the actual worker/storage/report workflow.
  Missing scoring evidence yields INCONCLUSIVE for an otherwise low assessment.
  Missing CT context yields partial source evidence without adding score points.
- Full offline regression suite: **223 passed**, with two existing dependency
  deprecation warnings. Retry recovery is verified by mocked HTTP tests.

Local artifacts are Git-ignored under `tmp/live-audit-2026-12-09/` and
`tmp/live-audit-2026-12-09-retry/`. Each contains the safe audit summary, isolated
database, and saved HTML/JSON reports. These are point-in-time observations;
another run may produce different provider responses.

## Remaining evidence needed

URLScan credentials and fresh-scan submission behavior were not live-tested.
This audit makes no claim about continuous availability, detection accuracy, or
representative investigation speed. The next evaluation step is an independently
labeled pilot dataset with frozen evidence, explicit abstentions, and separate
validation/test cases.
