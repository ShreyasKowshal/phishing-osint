# Five-minute interview demo

Run from the project root after installing `requirements.txt`:

```powershell
.\venv\Scripts\python.exe -m demo_app --output-dir tmp/interview-demo --port 8765
```

Open <http://127.0.0.1:8765>. The command prints direct links to four saved cases.
No API keys are needed. All evidence is invented, marked synthetic, and collected
against a fixed scenario clock. The real dashboard, graph, scorer, storage, and
report code display it. The server is read-only and blocks provider traffic.
The normal investigation form is hidden; POSTs, including the legacy endpoint,
are rejected. Stop with Ctrl+C.

Re-running the same command reuses unchanged demo snapshots and IDs. It refuses
unrelated directories, modified snapshots, or a changed model version. Use a new
directory for a new demonstration. The demo database/index stay under ignored
`tmp/`; real investigations and benchmark data are separate.

## Walkthrough

| Time | Action | Explanation |
| --- | --- | --- |
| 0:00–0:30 | Point out the synthetic banner | This demonstrates behavior with invented evidence. The research evaluations use separate frozen public data. |
| 0:30–1:30 | Select `high-risk` | Show 70/100 HIGH, the 40-point VirusTotal and 30-point Safe Browsing contributions, and complete scoring coverage. A score is a rule-based warning, not a probability. |
| 1:30–2:15 | Open a graph node or relationship | Inspect its saved source provenance. Show that shared IPs/CT IDs are investigation leads and add no score points. The graph may scroll horizontally; use the certificate filter to inspect CT records. |
| 2:15–3:00 | Select `stale-evidence` | The lookup completed, but the old zero-detection analysis leaves scoring coverage at 3/4 and produces INCONCLUSIVE. Collection time and analysis time differ. |
| 3:00–3:30 | Select `provider-gap` | A simulated rate limit and CT timeout remain visible. Job completion does not mean all evidence is available. |
| 3:30–4:00 | Select `manual-ip` | The unrelated manual IP has an invented abuse score of 100, but it is excluded from the target score. The target remains LOW, not guaranteed safe. |
| 4:00–4:30 | Use View report | The synthetic label is retained. Show saved contributions, source gaps, and the fingerprint. Exporting does not rescan. |
| 4:30–5:00 | Explain the measured evaluation | Mention 40 current-reference cases, disjoint validation/test domains, threshold freezing, and the held-out test's 60% decision coverage. Explain the narrow benign class and upstream-label overlap. |

Do not use demo timings as speed measurements or invented source findings as
real provider verdicts. The fixed source dates are intentional. A fresh label or
a fresh lookup does not guarantee a fresh provider analysis in actual use.

## Screenshots

These are unaltered captures of this synthetic demonstration. No real threat
investigations, credentials, or raw public-feed URLs are shown.

![Synthetic dashboard overview](assets/demo-overview.jpg)

![Synthetic exported report](assets/demo-report.jpg)

[Full dashboard capture](assets/demo-dashboard.jpg) includes the graph, score
contributions, coverage, and source cards. Screenshots show saved fixture data;
the banner and report label distinguish it from live evidence.

Verification on 2026-12-09: **285 tests passed on Windows and 285 in the
network-disabled Linux test container**, with one existing Starlette/httpx
deprecation warning on each. Browser checks covered the synthetic banner,
saved graph/report, stale-evidence abstention, and manual-IP exclusion. Synthetic
database exports are rejected by a real-labeled evaluation manifest.
