"""SQLite-backed investigation queue and immutable completed evidence snapshots."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from uuid import uuid4


def utc_now():
    return datetime.now(timezone.utc).isoformat()


class QueueFull(Exception):
    pass


class IdempotencyConflict(Exception):
    pass


class InvestigationStore:
    def __init__(self, path):
        self.path = Path(path).resolve()

    @contextmanager
    def connection(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise RuntimeError("Unsupported investigation database version.")
            connection.execute("""
                CREATE TABLE IF NOT EXISTS investigations (
                    id TEXT PRIMARY KEY,
                    request_key TEXT UNIQUE,
                    payload_json TEXT NOT NULL,
                    url TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN
                        ('queued', 'running', 'completed', 'failed', 'interrupted')),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    progress_json TEXT NOT NULL,
                    result_json TEXT,
                    error_json TEXT
                )
            """)
            connection.execute("CREATE INDEX IF NOT EXISTS investigations_queue ON investigations(state, created_at)")
            connection.execute("PRAGMA user_version=1")

    def create(self, payload, *, max_pending, request_key=None):
        serialized = json.dumps(payload, sort_keys=True)
        now = utc_now()
        investigation_id = str(uuid4())
        progress = {"stage": "queued", "completed_steps": 0,
                    "total_steps": 9 if payload.get("ip") else 8, "collectors": {}}
        with self.connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if request_key:
                previous = connection.execute(
                    "SELECT * FROM investigations WHERE request_key = ?", (request_key,)
                ).fetchone()
                if previous:
                    if previous["payload_json"] != serialized:
                        raise IdempotencyConflict()
                    return self.decode(previous)
            pending = connection.execute(
                "SELECT COUNT(*) FROM investigations WHERE state IN ('queued', 'running')"
            ).fetchone()[0]
            if pending >= max_pending:
                raise QueueFull()
            connection.execute("""
                INSERT INTO investigations
                (id, request_key, payload_json, url, state, created_at, updated_at, progress_json)
                VALUES (?, ?, ?, ?, 'queued', ?, ?, ?)
            """, (investigation_id, request_key, serialized, payload["url"], now, now, json.dumps(progress)))
        return self.get(investigation_id)

    def claim(self):
        """Serialize claims so concurrent worker threads never run the same job."""
        with self.connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM investigations WHERE state = 'queued' ORDER BY created_at, rowid LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            now = utc_now()
            connection.execute(
                "UPDATE investigations SET state='running', started_at=?, updated_at=? WHERE id=?",
                (now, now, row["id"]),
            )
            return {"id": row["id"], "payload": json.loads(row["payload_json"])}

    def save_progress(self, investigation_id, progress):
        with self.connection() as connection:
            connection.execute(
                "UPDATE investigations SET progress_json=?, updated_at=? WHERE id=? AND state='running'",
                (json.dumps(progress), utc_now(), investigation_id),
            )

    def complete(self, investigation_id, evidence):
        with self.connection() as connection:
            row = connection.execute(
                "SELECT progress_json FROM investigations WHERE id=? AND state='running'", (investigation_id,)
            ).fetchone()
            if row is None:
                return
            progress = json.loads(row["progress_json"])
            progress.update(stage="finished", completed_steps=progress["total_steps"])
            now = utc_now()
            connection.execute("""
                UPDATE investigations SET state='completed', result_json=?, progress_json=?,
                    finished_at=?, updated_at=? WHERE id=? AND state='running'
            """, (json.dumps(evidence), json.dumps(progress), now, now, investigation_id))

    def fail(self, investigation_id, *, interrupted=False):
        state = "interrupted" if interrupted else "failed"
        error = {"code": "investigation_interrupted" if interrupted else "investigation_failed",
                 "message": "Investigation stopped before completion. Saved source evidence is retained. Start a new investigation when ready."}
        with self.connection() as connection:
            now = utc_now()
            connection.execute("""
                UPDATE investigations SET state=?, error_json=?, finished_at=?, updated_at=?
                WHERE id=? AND state='running'
            """, (state, json.dumps(error), now, now, investigation_id))

    def recover_interrupted(self):
        # Only call after acquiring exclusive ownership of this database's worker service.
        with self.connection() as connection:
            now = utc_now()
            error = {"code": "server_restarted", "message": "The server stopped during this investigation. Saved evidence is retained; fresh scans were not automatically repeated."}
            connection.execute("""
                UPDATE investigations SET state='interrupted', error_json=?, finished_at=?, updated_at=?
                WHERE state='running'
            """, (json.dumps(error), now, now))

    def get(self, investigation_id):
        with self.connection() as connection:
            row = connection.execute("SELECT * FROM investigations WHERE id=?", (investigation_id,)).fetchone()
        return self.decode(row) if row else None

    def list(self, *, limit=20, offset=0, state=None):
        where = " WHERE state=?" if state else ""
        parameters = (state,) if state else ()
        with self.connection() as connection:
            connection.execute("BEGIN")
            total = connection.execute("SELECT COUNT(*) FROM investigations" + where, parameters).fetchone()[0]
            rows = connection.execute(
                "SELECT * FROM investigations" + where + " ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                (*parameters, limit, offset),
            ).fetchall()
        return {"items": [self.decode(row, summary=True) for row in rows], "total": total,
                "limit": limit, "offset": offset}

    def comparison_history(self, investigation_id, *, limit=200):
        """Bounded, consistent read of completed snapshots for exact-match leads."""
        with self.connection() as connection:
            connection.execute("BEGIN")
            total = connection.execute(
                "SELECT COUNT(*) FROM investigations WHERE state='completed' AND id != ?", (investigation_id,)
            ).fetchone()[0]
            rows = connection.execute(
                "SELECT * FROM investigations WHERE state='completed' AND id != ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (investigation_id, limit),
            ).fetchall()
        return {"items": [self.decode(row) for row in rows], "total": total, "limit": limit}

    @staticmethod
    def decode(row, *, summary=False):
        progress = json.loads(row["progress_json"])
        evidence = json.loads(row["result_json"]) if row["result_json"] else None
        item = {key: row[key] for key in ("id", "url", "state", "created_at", "updated_at", "started_at", "finished_at")}
        item["progress"] = {key: value for key, value in progress.items() if not summary or key != "collectors"}
        item["error"] = json.loads(row["error_json"]) if row["error_json"] else None
        item["assessment"] = {"score": evidence["risk"]["score"], "label": evidence["risk"]["label"],
                              "evidence_status": evidence["status"]} if evidence else None
        if summary and item["assessment"] is not None:
            item["assessment"]["scoring_status"] = evidence["risk"].get("assessment_status")
        if not summary:
            payload = json.loads(row["payload_json"])
            item["request"] = {key: value for key, value in payload.items() if not key.startswith("_")}
            item["submission_settings"] = {"urlscan_visibility": payload.get("_urlscan_visibility", "private")}
            item["result"] = evidence
        return item
