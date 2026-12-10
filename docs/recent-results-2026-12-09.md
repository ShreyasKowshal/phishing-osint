# Recent reference-set results — 2026-12-09

This 40-case evaluation exercises `heuristic-1.1` on recent published phishing
labels and official-site benign references. Decision coverage, abstentions, and
source bias materially limit interpretation.

## Frozen protocol

- 20 PhishTank records marked verified and online, with verification dates from
  2026-12-02 through 2026-12-09; retrieved 2026-12-09 at 16:51:29 UTC.
- 20 official HTTPS `.gov`/`.mil` websites explicitly listed by USAGov; directory
  retrieved 2026-12-09 at 16:51:30 UTC. Official provenance supplies the benign
  reference label; it is not a fresh content audit.
- Hash-ranked sampling and class-balanced split, seed 73; one URL per registered
  domain/IP, no overlap between validation and test, and no domains reused from
  the original UCI pilot. Unknown campaign overlap remains possible.
- 20 validation and 20 held-out test cases, each with 10 cases per class.
- Model `heuristic-1.1`, existing threshold 25 retained without optimization and
  frozen at `2026-12-09T16:59:34.750803+00:00`, before test collection.
- Lookup-only, one worker, at least 16 seconds between VirusTotal requests.
  No target-page visits, fresh scan submissions, selective reruns, or dropped
  inconclusive cases. Cases were collected in ID order, which can confound
  provider availability with source class over time.

Source SHA-256 fingerprints:

- PhishTank archive: `38c8f8aa2fa93c186de93f535baf09bd73069e9511a6de5c65fc4653de9b0c91`.
- USAGov HTML: `f58bf522cba1d6bf76fc99176ebc5dd39802ec3ac62b21a1ecefa3f7f531d6e0`.
- Prepared plan: `48775f77cc288a3e38d280b179f922d7e77c93175e80b6b4767128587b3d2cac`.

## Outcomes

| Outcome | Validation | Held-out test |
| --- | ---: | ---: |
| Labeled phishing / benign | 10 / 10 | 10 / 10 |
| True positives | 9 | 10 |
| False positives | 0 | 0 |
| True negatives | 2 | 2 |
| False negatives | 0 | 0 |
| Abstained phishing / benign | 1 / 8 | 0 / 8 |
| Decided / all cases | 11 / 20 | 12 / 20 |
| Decision coverage | 55% | 60% |
| Decisions with partial scoring evidence | 3 | 8 |
| Correct decisions / all cases | 11 / 20 | 12 / 20 |

All decided predictions matched their labels, but eight of ten benign test
cases abstained. A conditional 100% accuracy describes only 12 decided test
cases; it must not be presented as overall accuracy or a production claim.
The test's zero false positives describe only two decided benign cases.

## Evidence gaps

Six validation and seven test VirusTotal analyses were stale under the 30-day
policy despite their current lookup times. Validation IP coverage gaps included
three cases exceeding the five-associated-IP limit and four cases with
incomplete resolution/no public IPs. Those limits were preserved for testing.

crt.sh failed or timed out on 16 cases in each split. DNS errors affected four
validation and six test cases; RDAP was unavailable on one per split. Positive
findings were retained with partial-evidence warnings. Job completion did not
mean complete current intelligence.

## Reproduction and limits

See [the workflow](recent-evaluation.md) and the original source descriptions at
[PhishTank](https://phishtank.org/developer_info.php) and
[USAGov](https://www.usa.gov/agency-index). Local artifacts are under
`data/recent-evaluation-2026-12-09/`; frozen sources and their retrieval metadata
are in `data/recent-evaluation-2026-12-09-sources/`. Raw targets/evidence stay
Git-ignored. Each report includes a saved-snapshot fingerprint.

This is a small, balanced, source-confounded reference sample. Official-site
benign cases are unlike arbitrary user-submitted URLs. Feed and reputation
providers may share intelligence, labels were not independently re-verified,
and known-domain separation cannot exclude shared campaigns. These results do
not measure deployment-wide precision, general detection accuracy, or speed.
The original historical pilot remains unchanged and cannot be compared directly
to this different sample as proof of a model improvement.
