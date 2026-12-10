from copy import deepcopy
from threading import Event, Lock, Thread
import time
from unittest.mock import Mock
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

import main
from collectors.common import result, unavailable
from jobs import InvestigationWorkers
from storage import InvestigationStore


def final_evidence(payload):
    return {"url": payload["url"], "status": "partial", "risk": {"score": 0, "label": "INCONCLUSIVE"}}


def wait_for(client, identifier, state="completed"):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        response = client.get(f"/investigations/{identifier}")
        assert response.status_code == 200
        job = response.json()
        if job["state"] == state:
            return job
        if job["state"] in {"failed", "interrupted"} and job["state"] != state:
            pytest.fail(f"Unexpected job state: {job['state']}")
        time.sleep(0.01)
    pytest.fail(f"Investigation did not reach {state}")


def test_post_returns_before_slow_worker_and_get_exposes_saved_progress(tmp_path):
    entered, release = Event(), Event()
    def runner(payload, progress):
        progress({"stage": "virustotal", "completed_steps": 1, "total_steps": 8,
                  "collectors": {"dns": result("Cloudflare DNS", data={"A": ["8.8.8.8"]})}})
        entered.set()
        assert release.wait(4)
        return final_evidence(payload)
    application = main.create_app(db_path=tmp_path / "jobs.sqlite3", runner=runner, worker_count=1)
    with TestClient(application) as client:
        try:
            response = client.post("/investigations", json={"url": "https://example.com"})
            assert response.status_code == 202
            identifier = response.json()["id"]
            assert response.headers["Location"] == f"/investigations/{identifier}"
            assert response.headers["Cache-Control"] == "no-store"
            assert entered.wait(2)
            running = client.get(response.headers["Location"]).json()
            assert running["state"] == "running"
            assert running["result"] is None
            assert running["progress"]["collectors"]["dns"]["data"]["A"] == ["8.8.8.8"]
            assert client.get("/investigations").json()["total"] == 1
        finally:
            release.set()
        saved = wait_for(client, identifier)
        assert saved["result"]["status"] == "partial"
        assert saved["state"] == "completed"  # job success is distinct from evidence completeness


def test_result_survives_server_restart_without_rerunning(tmp_path):
    path = tmp_path / "jobs.sqlite3"
    first_runner = Mock(side_effect=lambda payload, progress: final_evidence(payload))
    with TestClient(main.create_app(db_path=path, runner=first_runner)) as client:
        identifier = client.post("/investigations", json={"url": "https://example.com"}).json()["id"]
        original = wait_for(client, identifier)
    second_runner = Mock(side_effect=AssertionError("Completed job must not run again"))
    with TestClient(main.create_app(db_path=path, runner=second_runner)) as client:
        restored = client.get(f"/investigations/{identifier}").json()
        assert restored == original
        assert client.get("/investigations").json()["items"][0]["id"] == identifier
        second_runner.assert_not_called()
    first_runner.assert_called_once()


def test_queued_job_runs_after_restart_with_saved_visibility(tmp_path):
    path = tmp_path / "jobs.sqlite3"
    store = InvestigationStore(path)
    store.initialize()
    job = store.create({"url": "https://example.com/", "ip": None, "submit_scans": True,
                        "_urlscan_visibility": "private"}, max_pending=50)
    runner = Mock(side_effect=lambda payload, progress: final_evidence(payload))
    with TestClient(main.create_app(db_path=path, runner=runner)) as client:
        assert wait_for(client, job["id"])["state"] == "completed"
    assert runner.call_args.args[0]["_urlscan_visibility"] == "private"


def test_failed_job_retains_evidence_without_exception_details(tmp_path):
    def runner(payload, progress):
        progress({"stage": "assessment", "completed_steps": 1, "total_steps": 8,
                  "collectors": {"dns": result("Cloudflare DNS", data={"A": ["8.8.8.8"]})}})
        raise RuntimeError("credential-do-not-expose")
    with TestClient(main.create_app(db_path=tmp_path / "jobs.sqlite3", runner=runner)) as client:
        identifier = client.post("/investigations", json={"url": "https://example.com"}).json()["id"]
        job = wait_for(client, identifier, "failed")
        assert "credential-do-not-expose" not in str(job)
        assert job["progress"]["collectors"]["dns"]["status"] == "completed"
        assert job["result"] is None


def test_worker_count_is_bounded_and_queue_reports_overload(tmp_path):
    release, both_started = Event(), Event()
    mutex = Lock()
    active, maximum = 0, 0
    def runner(payload, progress):
        nonlocal active, maximum
        with mutex:
            active += 1
            maximum = max(maximum, active)
            if active == 2:
                both_started.set()
        try:
            assert release.wait(4)
            return final_evidence(payload)
        finally:
            with mutex:
                active -= 1
    with TestClient(main.create_app(db_path=tmp_path / "jobs.sqlite3", runner=runner,
                                   worker_count=2, max_pending=3)) as client:
        try:
            receipts = [client.post("/investigations", json={"url": f"https://example.com/{n}"}) for n in range(3)]
            assert all(receipt.status_code == 202 for receipt in receipts)
            assert both_started.wait(2)
            assert client.get("/investigations?state=queued").json()["total"] == 1
            overloaded = client.post("/investigations", json={"url": "https://example.com/extra"})
            assert overloaded.status_code == 429
            assert overloaded.headers["Retry-After"] == "5"
        finally:
            release.set()
        for receipt in receipts:
            wait_for(client, receipt.json()["id"])
    assert maximum == 2


def test_idempotency_header_reuses_job_and_rejects_different_payload(tmp_path):
    runner = Mock(side_effect=lambda payload, progress: final_evidence(payload))
    with TestClient(main.create_app(db_path=tmp_path / "jobs.sqlite3", runner=runner)) as client:
        headers = {"Idempotency-Key": str(uuid4())}
        body = {"url": "abc.xyz"}
        first = client.post("/investigations", json=body, headers=headers)
        again = client.post("/investigations", json={"url": "https://abc.xyz/"}, headers=headers)
        assert first.status_code == again.status_code == 202
        assert first.json()["url"] == "https://abc.xyz/"
        assert first.json()["id"] == again.json()["id"]
        conflict = client.post("/investigations", json={"url": "https://example.com/other"}, headers=headers)
        assert conflict.status_code == 409
        wait_for(client, first.json()["id"])
    runner.assert_called_once()
    assert runner.call_args.args[0]["url"] == "https://abc.xyz/"


@pytest.mark.parametrize("body", [
    {"url": "ftp://example.com/"}, {"url": "https://example.com", "ip": "127.0.0.1"},
    {"url": "127.0.0.1"}, {"url": "localhost"}, {"url": "user:password@abc.xyz"},
])
def test_invalid_inputs_are_never_queued(tmp_path, body):
    runner = Mock()
    with TestClient(main.create_app(db_path=tmp_path / "jobs.sqlite3", runner=runner)) as client:
        assert client.post("/investigations", json=body).status_code == 422
        assert client.get("/investigations").json()["total"] == 0
    runner.assert_not_called()


def test_history_bounds_missing_ids_and_filters(tmp_path):
    with TestClient(main.create_app(db_path=tmp_path / "jobs.sqlite3", runner=Mock())) as client:
        assert client.get(f"/investigations/{uuid4()}").status_code == 404
        assert client.get("/investigations/not-a-uuid").status_code == 422
        for query in ("limit=0", "limit=101", "offset=-1", "state=invalid"):
            assert client.get(f"/investigations?{query}").status_code == 422


def test_second_server_cannot_recover_or_execute_active_jobs(tmp_path):
    store = InvestigationStore(tmp_path / "jobs.sqlite3")
    first = InvestigationWorkers(store, Mock())
    first.start()
    try:
        second = InvestigationWorkers(InvestigationStore(store.path), Mock())
        with pytest.raises(RuntimeError, match="active server"):
            second.start()
    finally:
        first.stop()


def test_shutdown_preserves_checkpoint_and_interrupts_between_steps(tmp_path):
    entered, release = Event(), Event()
    def runner(payload, progress):
        entered.set()
        assert release.wait(3)
        progress({"stage": "dns", "completed_steps": 1, "total_steps": 8,
                  "collectors": {"dns": result("Cloudflare DNS", data={"A": []})}})
        pytest.fail("Runner continued after shutdown checkpoint")
    store = InvestigationStore(tmp_path / "jobs.sqlite3")
    workers = InvestigationWorkers(store, runner, worker_count=1)
    workers.start()
    job = store.create({"url": "https://example.com/"}, max_pending=50)
    assert entered.wait(2)
    stopping = Thread(target=workers.stop)
    stopping.start()
    assert workers.stopping.wait(1)
    release.set()
    stopping.join(timeout=3)
    assert not stopping.is_alive()
    saved = store.get(job["id"])
    assert saved["state"] == "interrupted"
    assert saved["progress"]["completed_steps"] == 1


def test_engine_checkpoints_each_source_and_keeps_captured_visibility(monkeypatch):
    monkeypatch.setattr(main, "dns_lookup", lambda *args: result("Cloudflare DNS", data={"A": ["8.8.8.8"], "AAAA": []}))
    monkeypatch.setattr(main, "check_ip", lambda ip: result("AbuseIPDB", data={"ip": ip, "abuse_score": 0}))
    monkeypatch.setattr(main, "vt_scan", lambda *args, **kwargs: result("VirusTotal", data={"malicious": 0, "suspicious": 0, "freshness": {"status": "fresh"}}))
    monkeypatch.setattr(main, "gsb_check", lambda *args: result("Google Safe Browsing", data={"flagged": False, "threats": []}))
    monkeypatch.setattr(main, "whois_lookup", lambda *args: result("WHOIS/RDAP", data={"domain_age_days": 365}))
    monkeypatch.setattr(main, "check_domain", lambda *args: result("crt.sh"))
    scan = Mock(return_value=unavailable("URLScan", "submission_disabled", "Disabled", status="skipped"))
    monkeypatch.setattr(main, "urlscan_scan", scan)
    checkpoints = []
    payload = {"url": "https://example.com/", "ip": "1.1.1.1", "submit_scans": False, "_urlscan_visibility": "private"}
    evidence = main.background_runner(payload, lambda snapshot: checkpoints.append(deepcopy(snapshot)))
    assert evidence["status"] == "complete"
    assert checkpoints[0]["completed_steps"] == 0
    assert checkpoints[-1]["completed_steps"] == 8
    assert checkpoints[-1]["total_steps"] == 9
    assert len(checkpoints[-1]["collectors"]) == 7
    assert len(checkpoints[0]["collectors"]) == 0
    scan.assert_called_once_with("https://example.com/", submit=False, visibility="private")


def test_background_engine_provider_failure_completes_with_partial_evidence(tmp_path, monkeypatch):
    def failed(*args, **kwargs):
        raise RuntimeError("provider-private-details")
    for name in ("dns_lookup", "check_ip", "vt_scan", "gsb_check", "whois_lookup", "check_domain", "urlscan_scan"):
        monkeypatch.setattr(main, name, failed)
    with TestClient(main.create_app(db_path=tmp_path / "jobs.sqlite3")) as client:
        identifier = client.post("/investigations", json={"url": "https://example.com"}).json()["id"]
        job = wait_for(client, identifier)
        assert job["result"]["risk"]["label"] == "INCONCLUSIVE"
        assert job["result"]["status"] == "partial"
        assert len(job["result"]["collectors"]) == 7
        assert "provider-private-details" not in str(job)
