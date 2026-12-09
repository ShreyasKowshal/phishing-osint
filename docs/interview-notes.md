# Project explanation and interview notes

## A short introduction

“I built a phishing investigation platform that combines public URL reputation,
domain registration, DNS, certificate-transparency, and associated IP evidence.
FastAPI accepts investigations into a bounded SQLite-backed worker queue. The
dashboard shows progress, an explainable risk score, source coverage, evidence
age, and a provenance graph. Analysts can export saved reports and evaluate
frozen results against external labels, including cases where the system abstains.”

Use [the architecture diagram](architecture.md) to expand this into a two-minute
explanation and [the demo guide](demo-guide.md) for the walkthrough.

## Decisions you should be able to defend

| Topic | Explanation supported by the implementation |
| --- | --- |
| Background processing | The API returns HTTP 202 after saving a job. Two worker threads process a bounded local queue; the browser polls saved progress. Provider requests within a worker remain synchronous. |
| Durability | SQLite stores request settings, states, checkpoints, and final evidence. Atomic claims and one owning server process prevent duplicate local execution. Interrupted work is retained rather than silently replayed. |
| Explainability | Contributions expose which observations added points. The versioned heuristic and thresholds are documented; its score is not a calibrated probability. |
| Missing evidence | Errors, skipped checks, pending analyses, unknown registration ages, omitted IPs, and stale analysis dates remain explicit. Incomplete low assessments abstain. |
| Time consistency | A successful lookup can retrieve an old report. The 30-day VirusTotal policy affects scoring coverage; positive historical findings retain warnings. It is an uncalibrated policy. |
| IP scope | Only DNS-associated public IPs or the URL's public IP literal influence the target's IP score. Unrelated manual IPs remain separate. |
| Correlation | Exact saved relationships have provenance. Shared hosting and historical CT records do not establish ownership or campaign membership. Correlation adds no points. |
| Public-data handling | Default operation uses existing intelligence. Fresh third-party scans require explicit opt-in and public-resolution checks. Reports escape values and defang their inventory. |
| Report integrity | A SHA-256 fingerprint detects changes relative to a known saved digest. It does not authenticate a provider or prove its findings are true. |
| Verification | Offline regression tests mock providers. CI definitions cover Windows/Linux and Docker builds; a network-disabled container check verifies saved evidence across restart. |

## The strongest debugging example

The historical pilot had two phishing-label misses at score zero. Investigation
found that their zero-detection VirusTotal reports were about 1649 and 220 days
old at collection. Model `heuristic-1.1` makes old negative findings incomplete
current evidence. On diagnostic copies, both cases became INCONCLUSIVE rather
than LOW. They did not become detected phishing cases, and the historical pilot
was not overwritten or relabeled to claim an accuracy improvement.

Another example is a `.de` registration-routing 404. The documented DENIC route
recovered registration context, but the response still lacked a usable creation
date. The application kept age unknown rather than inventing a value.

## Explain the evaluation honestly

There are two documented studies: a 12-case historical UCI pilot and a 40-case
recent-feed/official-reference evaluation. They use different samples and cannot
establish a causal model improvement by direct comparison.

For the latter, each split had 10 phishing and 10 benign references. The threshold
was fixed at 25 before test collection. Held-out results were 10 true positives,
2 true negatives, no decided errors, and 8 benign abstentions: **60% decision
coverage**. Zero false positives were observed among only two decided benign
cases. The benign class was limited to official government/military sites, and
feed labels may share upstream intelligence with reputation providers. Describe
this as a reference-set measurement; do not claim “100% production accuracy.”

Useful follow-up work includes diverse recently labeled benign paths, independent
analyst corroboration, shared provider-quota controls, and another held-out sample
after scoring changes. Public deployment additionally needs authentication and
operational controls. The current application is a local prototype.

## Résumé bullet drafts

Adapt these to the work you understand and can demonstrate:

- Built a FastAPI phishing investigation platform integrating seven OSINT
  collectors, with durable SQLite job processing, saved progress, and source
  provenance across URL, DNS, registration, certificate-log, and IP evidence.
- Implemented versioned, explainable risk scoring with evidence-freshness checks,
  explicit abstention on incomplete low assessments, and separation of unrelated
  manual-IP reputation from target scoring.
- Added saved-evidence correlation graphs, offline HTML/JSON reports with snapshot
  fingerprints, reproducible labeled evaluation, and Docker/cross-platform CI
  verification.

Optional measured detail: “Evaluated 40 recent public-reference cases with a
frozen threshold, reporting detection outcomes alongside 60% held-out decision
coverage and dataset limitations.” Keep the case count, split, and caveats with
any metric. Hosted GitHub Actions execution remains pending an authorized push;
the checks have been verified locally.

Live integration checks used lookup-only mode. Fresh URLScan submissions were
not live-tested; their behavior is covered by mocked integration tests. Explain
that boundary when discussing provider verification.
