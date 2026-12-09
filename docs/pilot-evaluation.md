# Frozen pilot workflow

Prepare labels before viewing application scores. Collect validation first, fix
the threshold, then collect and evaluate the held-out test split. Keep the raw
inputs and reports private under Git-ignored `data/` or `tmp/`.

## Public source and sampling

The optional importer reads the official local archive of
[PhiUSIIL, UCI dataset 967](https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset).
Attribution: Arvind Prasad and Shalini Chandra (2024), *PhiUSIIL Phishing URL
(Website)*, UCI Machine Learning Repository, licensed CC BY 4.0;
[associated paper](https://doi.org/10.1016/j.cose.2023.103545).
UCI defines **0 = phishing, 1 = legitimate**. The importer translates those to
`phishing` and `benign` and uses only the URL and label columns. It never extracts
archive paths, visits listed targets, or consumes the dataset's webpage features.

Download the official archive using the UCI page's Download link, saving it as
`tmp/phiusiil-uci-967.zip`. Then run from the project root:

```powershell
.\venv\Scripts\python.exe -m evaluation.uci_pilot --archive tmp/phiusiil-uci-967.zip --output data/pilot-candidates.json --per-class 6 --seed 42
.\venv\Scripts\python.exe -m evaluation.pilot prepare --candidates data/pilot-candidates.json --output-dir data/pilot --seed 42
```

Use new output paths. The importer records the archive SHA-256, seed, selected
CSV line numbers, attribution, and label convention. It ranks raw URLs by
SHA-256 of `seed|URL`, retains a bounded pool of 200 candidates per class (or
20 times the requested count, whichever is larger), then selects public,
normalizable targets with distinct registered domains/IPs. Its class-balanced
sample deliberately differs from real-world prevalence.

Original label timestamps are unavailable. `labeled_at` records the import time,
and every case's provenance states that explicitly. These are historical
published labels, not current analyst verification. Domains may have changed
owners or purpose; provider intelligence may share upstream sources with the
dataset. Known campaign IDs can be supplied manually; unknown campaign overlap
cannot be excluded by domain separation alone.

## Own independent labels

Instead of the public importer, supply JSON with this shape (replace all values):

```json
{
  "schema_version": "1.0",
  "dataset_id": "my-pilot",
  "description": "Explain sampling, label sources, dates, and limitations.",
  "cases": [
    {
      "id": "case-001",
      "url": "https://example.com/",
      "label": "benign",
      "label_source": "Independent dated evidence and analyst rationale; never this application's verdict.",
      "labeled_at": "2026-12-09T00:00:00Z",
      "campaign_id": null
    }
  ]
}
```

This one-case example is structurally illustrative and cannot prepare a pilot.
Provide at least two cases per class and at most 40 total. Case IDs must use
letters, digits, underscores, or hyphens. Duplicate IDs, normalized URLs,
registered domains/IPs, and supplied campaign IDs are rejected before collection.
This first pilot intentionally keeps one case per group. Preparation makes no
provider requests. The tool validates provenance fields, not their truth.

## Collect, freeze, and evaluate

Collection uses configured API keys and quotas. It sends lookup requests to the
existing providers, shares the target with them, and blocks fresh submissions.
URLScan is skipped. It uses one worker and a separate SQLite database per split.
No target webpage is visited.

VirusTotal lookups made by this CLI are spaced at least 16 seconds apart by
default. Use `--vt-interval` to match the account's quota. This pacing does not
retry unavailable evidence or guarantee that other provider quotas are sufficient.

```powershell
.\venv\Scripts\python.exe -m evaluation.pilot collect --plan data/pilot/plan.json --split validation
.\venv\Scripts\python.exe -m evaluation --manifest data/pilot/validation/manifest.json --output-dir data/pilot/validation/evaluation --threshold 25
# Review validation outcomes. Choose and document the threshold here.
.\venv\Scripts\python.exe -m evaluation.pilot freeze --plan data/pilot/plan.json --threshold 25
.\venv\Scripts\python.exe -m evaluation.pilot collect --plan data/pilot/plan.json --split test
.\venv\Scripts\python.exe -m evaluation --manifest data/pilot/test/manifest.json --output-dir data/pilot/test/evaluation --threshold 25
```

Use the frozen threshold in the last command; the general evaluator still accepts
an explicit threshold for research comparisons. Test collection requires
`decision.json`, binding the threshold to the plan, model, validation manifest,
and validation snapshot fingerprints. Changes to those inputs block test
collection. It cannot freeze a second decision over an existing one. Fingerprints
are consistency checks, not digital signatures or proof of a blind experiment.

Saved terminal jobs—including failed/interrupted jobs—are reused on another
`collect` invocation. Queued jobs resume; previously running jobs interrupted by
restart are retained rather than automatically repeated. Partial results remain
in the manifest and contribute abstentions where appropriate. Reports are
written once and never silently refreshed or overwritten. A new sample or
collection attempt needs a new prepared directory; do not selectively rerun
only difficult cases to improve metrics.

The plan fixes the scoring model version. Model changes require a new pilot.
Case IDs and terminal job states appear in collection output; full target lists
remain in local input and report files. API quota exhaustion can yield partial
evidence while the collection itself completes successfully—inspect evidence
coverage and abstentions in the evaluation.

Report decided-case metrics together with coverage, class counts, abstentions,
threshold, model version, and temporal/source limitations. Never equate a small
historical pilot with production accuracy or a probability of phishing.
