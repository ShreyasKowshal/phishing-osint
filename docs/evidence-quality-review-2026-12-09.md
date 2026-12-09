# Pilot evidence-quality review — 2026-12-09

The first pilot exposed outdated reputation reports and registration-route gaps.
This change makes evidence age explicit and improves one documented registry
route. It does not establish improved phishing detection accuracy.

## Validation misses

Both validation false negatives had score zero and no saved Safe Browsing flag.
Their VirusTotal results had zero malicious detections, but their last-analysis
times were substantially older than their collection times:

| Validation case | Saved last analysis (UTC) | Age at collection | Original assessment |
| --- | --- | ---: | --- |
| `uci967-row-174970` | 2022-06-04 22:51:40 | 1648.735 days | LOW, 0/100 |
| `uci967-row-178231` | 2026-05-03 08:26:36 | 220.336 days | LOW, 0/100 |

[VirusTotal documents `last_analysis_date`](https://docs.virustotal.com/reference/url-object)
as the last scan time. Fetching that report today does not make its analysis
current. The saved reports do not establish the present state of either target
or explain the historical-label mismatch. Neither target page was visited.

## Model `heuristic-1.1`

The scoring weights and label thresholds are unchanged. Current scoring coverage
now requires VirusTotal analysis freshness. The explicit policy is a maximum
analysis age of **30 days**, measured at collection time. This is an uncalibrated
policy choice; it was not optimized against either pilot split.

Stale, undated, invalid, or future-dated analyses leave that scoring check
incomplete. Existing positive engine verdicts retain their warning points and
receive an age warning; negative historical findings cannot support a LOW
assessment. A completed new scan can establish freshness through its observed
completion even when its provider timestamp is missing, with that basis recorded
explicitly. No new scans are triggered automatically.

An offline diagnostic applied the new policy to copies of the two validation
cases, using their original collection times. Both stayed at score zero and
became INCONCLUSIVE. This corrects unsupported reassurance; neither case became
a detected phishing case. No held-out test scores were recalculated or used to
select a new threshold. The original model-1.0 pilot, its reports, decision,
manifests, and evaluation summaries remain intact.

## Provider findings

- Saved DNS failures in the pilot were NXDOMAIN responses. They now have the
  specific `dns_nxdomain` code and explain that the queried name did not exist at
  lookup time. This is not evidence of maliciousness or a transport outage.
- Registration failures were HTTP 404 responses. [RDAP.org documents](https://about.rdap.org/)
  that its own 404 may mean no authoritative service is known; a registry 404 can
  have a different meaning. The collector now reports `rdap_unavailable` rather
  than implying registration or maliciousness from that response alone.
- [DENIC documents a fixed HTTPS RDAP service](https://www.denic.de/en/services/whois-service/rdap-service/)
  for `.de`. After a bootstrap-route 404, the collector attempts that route once.
  The live validation-domain check returned HTTP 404 from RDAP.org, followed by
  HTTP 200 from DENIC. Registration context was recovered, but a usable creation
  date was not disclosed; domain age correctly remained unknown.
- The live `.gh` validation-domain check still returned HTTP 404 and remains
  unavailable. No unsupported age estimate or empty clean result was substituted.
- crt.sh gateway errors/timeouts remain an external availability limitation.
  Its previously added single gateway retry remains bounded; no repeated scans
  or target-page requests were introduced.

## Verification and remaining work

Regression tests cover the 30-day boundary, unknown and invalid dates, stale
negative abstention, preserved historical positives, new-scan completion
provenance, fixed-origin RDAP fallback, wrong-domain response rejection,
NXDOMAIN classification, report warnings, and snapshot preservation.

Browser verification used synthetic local fixtures with provider requests
blocked. It confirmed stale negative INCONCLUSIVE assessments, retained MEDIUM
historical warnings, visible analysis timestamps, distinct source/scoring
completeness in history, and warnings in the HTML report. The new history field
is summary-only so full saved-snapshot fingerprints remain stable.

A hash check confirmed all 18 original pilot JSON files were unchanged. A new
model needs new validation and a fresh held-out sample before any detection
performance claim. Investigating historical-label changes needs independent,
dated corroboration; the current saved evidence cannot resolve them.

Final verification: **269 tests passed**, with two existing dependency
deprecation warnings. All 12 original database snapshots still match their
frozen export fingerprints, and both original evaluation confusion matrices
remain unchanged. Dependency, JavaScript syntax, and whitespace checks passed.
