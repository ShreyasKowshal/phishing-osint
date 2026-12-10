# First public-data pilot — 2026-12-09

This record reports a small historical-label pilot, including validation misses
and missing evidence. It is not a production detection-accuracy claim.

## Protocol

- Source: Prasad & Chandra (2024), [PhiUSIIL, UCI dataset 967](https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset), CC BY 4.0.
- Official archive SHA-256: `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`.
- Sample: 12 URLs, six per published class; deterministic URL-hash sampling and
  split seed 42; one URL per registered domain/IP. Six validation and six test
  cases, each with three phishing and three benign labels. No domain overlap.
- Labels were imported before collection from the dataset's official convention:
  `0 = phishing`, `1 = legitimate`. Import timestamps are explicitly distinguished
  from unknown original labeling timestamps in each case's provenance.
- Model: `heuristic-1.0`. Existing threshold **25**, retained without tuning.
  Frozen after validation, before test collection, at
  `2026-12-09T16:30:59.114645+00:00`.
- Lookup-only collection using one worker. No target pages visited; no fresh
  VirusTotal or URLScan submissions. All selected cases were kept. Provider
  failures were not grounds for removing or selectively rerunning cases.

## Observed outcomes

| Outcome | Validation | Held-out test |
| --- | ---: | ---: |
| Labeled phishing / benign | 3 / 3 | 3 / 3 |
| True positives | 1 | 3 |
| False positives | 0 | 0 |
| True negatives | 1 | 3 |
| False negatives | 2 | 0 |
| Abstained phishing / benign | 0 / 2 | 0 / 0 |
| Decisions / all cases | 4 / 6 | 6 / 6 |
| Decisions with partial scoring evidence | 1 | 3 |
| Correct decisions / all cases | 2 / 6 | 6 / 6 |

The six held-out predictions matched their published labels. This tiny result
must be described together with the validation misses and abstentions. It does
not support a résumé claim of “100% phishing detection accuracy.”

## Gaps exposed

Both validation false negatives had saved score 0, zero VirusTotal malicious
detections, and no Google Safe Browsing flag. Their case IDs are
`uci967-row-174970` and `uci967-row-178231`. Their current provider observations
do not explain why the historical dataset labels differ. Possible time changes
and upstream coverage gaps need further evidence; no causal explanation was
established. Lowering a positive score threshold cannot distinguish these cases
from benign score-zero cases.

Two benign validation cases abstained because scoring evidence was incomplete.
Domain-registration failures affected two cases in each split. DNS errors
affected one in each split. crt.sh errors/timeouts affected four cases in each
split. CT gaps do not add risk points; job completion and a decided warning do
not imply complete source evidence. Several positive decisions retained strong
evidence despite other missing scoring checks.

## Artifacts and interpretation

Local frozen inputs and reports are under `data/pilot-uci967/`, including
`plan.json`, `decision.json`, per-split databases and JSON reports, manifests,
and HTML/JSON evaluation summaries. Raw targets and provider evidence are
Git-ignored. The archive is under `tmp/phiusiil-uci-967.zip`; imported labels are
in `data/pilot-uci967-candidates.json`.

Published labels are external to this application's score but have not been
independently re-verified today. They may share upstream intelligence with the
providers. The dataset is historical, current lookups occur later, sampling is
small and class-balanced, and unknown campaigns could cross distinct domains.
No representative accuracy, prevalence-adjusted precision, or speed claim is
supported. Repeating live collection may change the result; evaluating the same
frozen snapshots preserves the evidence and outcomes.

Next work should investigate provider coverage and historical-label mismatches,
then use a larger, recently labeled sample with an explicitly held-out test set.
Any scoring change needs a new model version and new validation; keep this test
result as a record rather than tuning against it.

Verification: **243 offline tests passed** with two existing dependency
deprecation warnings. Both collected splits were resumed with provider requests
blocked; no requests occurred and all JSON artifacts retained their hashes.
Plan-domain separation, the unchanged threshold decision, dependency consistency,
JavaScript syntax, and Git whitespace checks passed.
