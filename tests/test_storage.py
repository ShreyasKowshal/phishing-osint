from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from storage import IdempotencyConflict, InvestigationStore, QueueFull


@pytest.fixture
def store(tmp_path):
    database = InvestigationStore(tmp_path / "history.sqlite3")
    database.initialize()
    return database


def payload(url="https://example.com/"):
    return {"url": url, "ip": None, "submit_scans": False, "_urlscan_visibility": "private"}


def evidence():
    return {"status": "partial", "risk": {"score": 0, "label": "INCONCLUSIVE"}}


def test_create_persist_and_reopen(store):
    job = store.create(payload("https://example.com/?q=';DROP TABLE investigations;--"), max_pending=50)
    reopened = InvestigationStore(store.path)
    reopened.initialize()
    saved = reopened.get(job["id"])
    assert saved["state"] == "queued"
    assert saved["url"] == job["url"]
    assert saved["request"]["submit_scans"] is False
    assert saved["submission_settings"]["urlscan_visibility"] == "private"
    assert "_urlscan_visibility" not in saved["request"]
    assert reopened.list()["total"] == 1


def test_claims_are_atomic_across_threads(store):
    identifiers = {store.create(payload(), max_pending=50)["id"] for _ in range(12)}
    with ThreadPoolExecutor(max_workers=4) as pool:
        claims = list(pool.map(lambda _: store.claim(), range(16)))
    actual = [claim["id"] for claim in claims if claim]
    assert set(actual) == identifiers
    assert len(actual) == len(set(actual)) == 12


def test_queue_capacity_is_atomic_across_threads(store):
    def enqueue(_):
        try:
            return store.create(payload(), max_pending=3)["id"]
        except QueueFull:
            return None
    with ThreadPoolExecutor(max_workers=4) as pool:
        accepted = list(pool.map(enqueue, range(12)))
    assert sum(identifier is not None for identifier in accepted) == 3
    assert store.list()["total"] == 3


def test_capacity_includes_running_jobs_and_releases_terminal_jobs(store):
    job = store.create(payload(), max_pending=1)
    assert store.claim()["id"] == job["id"]
    with pytest.raises(QueueFull):
        store.create(payload(), max_pending=1)
    store.complete(job["id"], evidence())
    assert store.create(payload(), max_pending=1)["state"] == "queued"


def test_idempotent_create_does_not_repeat_jobs_even_when_queue_full(store):
    key = str(uuid4())
    original = store.create(payload(), max_pending=1, request_key=key)
    repeated = store.create(payload(), max_pending=1, request_key=key)
    assert repeated["id"] == original["id"]
    with pytest.raises(IdempotencyConflict):
        store.create(payload("https://other.example.com/"), max_pending=1, request_key=key)
    assert store.list()["total"] == 1


def test_restart_marks_running_interrupted_and_preserves_queue_and_evidence(store):
    running = store.create(payload(), max_pending=50)
    store.claim()
    checkpoint = {"stage": "virustotal", "completed_steps": 2, "total_steps": 8,
                  "collectors": {"dns": {"status": "completed", "data": {"A": ["8.8.8.8"]}}}}
    store.save_progress(running["id"], checkpoint)
    queued = store.create({**payload(), "submit_scans": True}, max_pending=50)
    restarted = InvestigationStore(store.path)
    restarted.recover_interrupted()
    saved = restarted.get(running["id"])
    assert saved["state"] == "interrupted"
    assert saved["error"]["code"] == "server_restarted"
    assert saved["progress"] == checkpoint
    assert restarted.get(queued["id"])["state"] == "queued"


def test_completed_result_is_immutable_to_late_progress_and_failure(store):
    job = store.create(payload(), max_pending=50)
    store.claim()
    store.complete(job["id"], evidence())
    store.fail(job["id"])
    store.save_progress(job["id"], {"stage": "incorrect"})
    saved = store.get(job["id"])
    assert saved["state"] == "completed"
    assert saved["result"] == evidence()
    assert saved["progress"]["completed_steps"] == 8
    assert saved["finished_at"] is not None


def test_history_is_paginated_filtered_and_omits_full_evidence(store):
    ids = [store.create(payload(f"https://example.com/{index}"), max_pending=50)["id"] for index in range(4)]
    store.claim()
    store.complete(ids[0], evidence())
    page = store.list(limit=2, offset=1)
    assert page["total"] == 4
    assert [item["id"] for item in page["items"]] == [ids[2], ids[1]]
    assert "result" not in page["items"][0]
    assert "collectors" not in page["items"][0]["progress"]
    complete = store.list(state="completed")
    assert complete["total"] == 1
    assert complete["items"][0]["assessment"]["evidence_status"] == "partial"
    assert "scoring_status" in complete["items"][0]["assessment"]
    # Additive history metadata must not change canonical full snapshots/digests.
    assert "scoring_status" not in store.get(ids[0])["assessment"]


def test_missing_job_returns_none(store):
    assert store.get(str(uuid4())) is None
