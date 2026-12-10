"""Read-only interview demo with invented evidence and no provider traffic."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys
from unittest.mock import patch

from fastapi.responses import HTMLResponse, JSONResponse
import uvicorn

from config import BASE_DIR
from evaluation.demo import FIXTURE_TIME, demo_job, source
from evidence_quality import analysis_freshness
from main import create_app
from reports import snapshot_digest
from scorer import SCORING_MODEL_VERSION, calculate_risk_score
from storage import InvestigationStore


SCENARIOS = ("high-risk", "stale-evidence", "provider-gap", "manual-ip")
BANNER = '''<aside class="demo-banner" role="note" aria-label="Synthetic demonstration">
<strong>SYNTHETIC DEMONSTRATION</strong> — Invented evidence, fixed scenario dates.
Read-only; no live lookups or fresh scans. Example-domain/IP relationships are fictional.
</aside>'''
DEMO_STYLE = '''<style>
.demo-banner {max-width:1200px;margin:0 auto 20px;padding:14px 18px;border:1px solid #d29922;
border-radius:8px;background:#302513;color:#f2cc60;font-size:14px;line-height:1.6;}
#investigateForm {display:none;}
</style>'''


def scenario(name):
    fixture = demo_job(name, malicious=12 if name == "high-risk" else 0, flagged=name == "high-risk")
    evidence = fixture["result"]
    evidence["synthetic_fixture"] = True
    evidence["submission"] = {"requested": False, "enabled": False}
    sources = evidence["collectors"]
    sources["virustotal"]["data"]["mode"] = "existing_report"
    sources["urlscan"]["error"] = {"code": "submission_disabled", "message": "Synthetic demo: fresh scan submissions are disabled."}
    sources["crtsh"]["data"] = {
        "query_domain": "example.com", "certificates_found": 1,
        "certificates": [{"id": "900000001", "dns_names": ["example.com", "login.example.com"],
                          "issuer": "SYNTHETIC demonstration CA", "not_before": "2025-12-01T00:00:00Z",
                          "not_after": "2026-03-01T00:00:00Z", "names_truncated": False}],
        "details_truncated": False}
    if name == "stale-evidence":
        sources["virustotal"]["data"].update(
            analysis_date=1654383100,
            freshness=analysis_freshness(1654383100, observed_at=FIXTURE_TIME))
    elif name == "provider-gap":
        sources["google_safe_browsing"].update(status="error", data={}, error={
            "code": "rate_limited", "message": "Synthetic demonstration: provider rate limit reached."})
        sources["crtsh"].update(status="error", data={}, error={
            "code": "timeout", "message": "Synthetic demonstration: CT request timed out."})
    elif name == "manual-ip":
        fixture["request"]["ip"] = "1.1.1.1"
        evidence["manual_ip"] = {"ip": "1.1.1.1", "associated_with_target": False, "used_in_score": False,
            "result": source("AbuseIPDB", {"ip": "1.1.1.1", "abuse_score": 100,
                "note": "Invented reputation for a demonstration; not a claim about this real public IP."})}
    evidence["risk"] = calculate_risk_score(sources)
    completed = sum(value["status"] == "completed" for value in sources.values())
    evidence["coverage"] = {"completed": completed, "applicable": 6, "total": 7}
    evidence["status"] = "complete" if completed == 6 else "partial"
    return fixture


def seed_demo(directory):
    directory = Path(directory).resolve()
    index_path = directory / "demo-index.json"
    database = directory / "demo.sqlite3"
    store = InvestigationStore(database)
    if directory.exists():
        if not index_path.is_file() or not database.is_file():
            raise ValueError("Choose a new directory; this path is not an owned demo.")
        index = json.loads(index_path.read_text(encoding="utf-8"))
        if index.get("synthetic_demo") is not True or index.get("model_version") != SCORING_MODEL_VERSION:
            raise ValueError("Demo model changed or ownership is missing. Choose a new directory.")
        if set(index.get("cases", {})) != set(SCENARIOS) or store.list()["total"] != len(SCENARIOS):
            raise ValueError("Demo cases changed. Choose a new directory.")
        for name, entry in index["cases"].items():
            saved = store.get(entry["id"])
            if (not saved or saved["state"] != "completed" or
                    saved["result"].get("synthetic_fixture") is not True or
                    saved["url"] != scenario(name)["url"] or snapshot_digest(saved) != entry["snapshot_sha256"]):
                raise ValueError("Saved demo evidence changed; it was not overwritten.")
        return database, index
    directory.mkdir(parents=True)
    store.initialize()
    index = {"synthetic_demo": True, "model_version": SCORING_MODEL_VERSION, "cases": {}}
    for name in SCENARIOS:
        fixture = scenario(name)
        job = store.create({**fixture["request"], "_urlscan_visibility": "private"}, max_pending=50)
        store.claim()
        evidence = deepcopy(fixture["result"])
        total = 9 if fixture["request"]["ip"] else 8
        store.save_progress(job["id"], {"stage": "assessment", "completed_steps": total,
                                       "total_steps": total, "collectors": evidence["collectors"]})
        store.complete(job["id"], evidence)
        saved = store.get(job["id"])
        index["cases"][name] = {"id": job["id"], "snapshot_sha256": snapshot_digest(saved)}
    index_path.write_text(json.dumps(index, indent=2), encoding="utf-8")
    return database, index


def create_demo_app(directory):
    database, index = seed_demo(directory)

    def disabled_runner(*args):
        raise RuntimeError("The synthetic demonstration cannot execute investigations.")

    application = create_app(db_path=database, runner=disabled_runner, worker_count=1)
    application.state.demo_index = index

    @application.middleware("http")
    async def read_only_demo(request, call_next):
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            return JSONResponse({"detail": "Synthetic demonstration is read-only. Live investigations and submissions are disabled."}, status_code=405)
        if request.url.path == "/" and request.method == "GET":
            html = (BASE_DIR / "static/index.html").read_text(encoding="utf-8")
            html = html.replace("</head>", DEMO_STYLE + "</head>").replace("<body>", "<body>" + BANNER)
            html = html.replace("<title>Phishing OSINT Investigator</title>", "<title>Phishing OSINT Investigator — Synthetic demo</title>")
            return HTMLResponse(html, headers={"Cache-Control": "no-store"})
        return await call_next(request)
    return application


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run a read-only, synthetic interview demo on localhost without provider calls.")
    parser.add_argument("--output-dir", type=Path, required=True, help="New directory, or an unchanged demo previously created by this command.")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("Port must be from 1 to 65535.")
    try:
        application = create_demo_app(args.output_dir)
    except (ValueError, OSError, KeyError, TypeError):
        print("Demo could not open an owned, unchanged fixture directory. Choose a new output directory.", file=sys.stderr)
        return 2
    print("SYNTHETIC READ-ONLY DEMO: invented evidence, no live lookups or fresh scans.", flush=True)
    for name, entry in application.state.demo_index["cases"].items():
        print(f"{name}: http://127.0.0.1:{args.port}/?investigation={entry['id']}", flush=True)
    with patch("requests.request", side_effect=RuntimeError("Provider traffic is disabled in the synthetic demo.")):
        uvicorn.run(application, host="127.0.0.1", port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
