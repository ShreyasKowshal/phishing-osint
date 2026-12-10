# Recent public-feed and official-reference evaluation

This workflow complements the historical UCI pilot with recent public phishing
labels and documented benign references. It does not treat a popular domain or
an application score as independent ground truth.

## Sources and provenance

- [PhishTank downloadable database](https://phishtank.org/developer_info.php):
  use one frozen `online-valid.json.bz2` download. Eligible records must have
  `verified: "yes"`, `online: "yes"`, and a timezone-aware verification timestamp
  within seven days before retrieval. The feed's online status is its own
  observation, not a fresh target-page check by this application.
- [USAGov agency directory](https://www.usa.gov/agency-index): use the frozen
  HTML response. Eligible benign references are HTTPS `.gov`/`.mil` links in
  explicit **Website:** fields. Navigation/contact links are excluded. These
  labels describe official operator provenance, not a content safety audit.

The offline importer reads `phishtank.json.bz2` and `agencies.html` from a source
directory. Each needs a companion `<filename>.metadata.json` recording its
official `source` URL, `http_status: 200`, timezone-aware `retrieved_at`, and
`sha256` of the exact saved bytes. It verifies fingerprints before sampling.
No target-page requests or provider lookups occur during import/preparation.
Keep raw source data and target lists under Git-ignored `data/` or `tmp/`.

## Sampling and execution

The new evaluation uses 20 cases per class, seed 73, one URL per registered
domain/IP. URLs are selected by a deterministic hash rank. Domains from the
original pilot are excluded. Split assignment is fixed before lookups, with
10 cases per class in validation and 10 per class in test. Known campaigns can
be marked manually; distinct domains do not rule out unknown campaign overlap.

```powershell
.\venv\Scripts\python.exe -m evaluation.recent --source-dir data/recent-evaluation-2026-12-09-sources --output data/recent-evaluation-2026-12-09-candidates.json --exclude-plan data/pilot-uci967/plan.json --per-class 20 --seed 73
.\venv\Scripts\python.exe -m evaluation.pilot prepare --candidates data/recent-evaluation-2026-12-09-candidates.json --output-dir data/recent-evaluation-2026-12-09 --seed 73
.\venv\Scripts\python.exe -m evaluation.pilot collect --plan data/recent-evaluation-2026-12-09/plan.json --split validation --vt-interval 16
.\venv\Scripts\python.exe -m evaluation --manifest data/recent-evaluation-2026-12-09/validation/manifest.json --output-dir data/recent-evaluation-2026-12-09/validation/evaluation --threshold 25
.\venv\Scripts\python.exe -m evaluation.pilot freeze --plan data/recent-evaluation-2026-12-09/plan.json --threshold 25
.\venv\Scripts\python.exe -m evaluation.pilot collect --plan data/recent-evaluation-2026-12-09/plan.json --split test --vt-interval 16
.\venv\Scripts\python.exe -m evaluation --manifest data/recent-evaluation-2026-12-09/test/manifest.json --output-dir data/recent-evaluation-2026-12-09/test/evaluation --threshold 25
```

New output paths are required for a different sample. Collection can resume
without repeating terminal jobs or overwriting their reports. The CLI now spaces
VirusTotal requests by at least 16 seconds by default; `--vt-interval` can be
adjusted to the account's quota. Other provider quotas still apply. No fresh
scans or URLScan submissions are made. Requests only go to the existing lookup
providers, with the documented fixed DENIC route allowed for `.de` registration.

Model and threshold are recorded in the plan/decision; the original pilot remains
unchanged. Report all abstentions, partial scoring decisions, provider errors,
false positives/negatives, and both class counts alongside conditional metrics.

## Limits on interpretation

This is a larger **reference-set evaluation**, not representative production
accuracy. Benign cases are limited to official government/military sites, while
phishing cases come from a community feed. Source/class confounding, upstream
intelligence overlap, domain/campaign correlation, feed selection, and label
uncertainty can inflate results. Cases are collected in ID order, so availability
and quota changes during collection can affect source classes differently.
Fresh source labels also do not guarantee fresh existing VirusTotal reports.

The balanced sample differs from real-world phishing prevalence. Do not turn its
precision or six/ten/twenty successful examples into a deployment-wide promise.
Future datasets should diversify benign paths and operators, add recent analyst
corroboration, and use a new held-out sample after any scoring change.
