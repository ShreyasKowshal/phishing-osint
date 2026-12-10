"""Bounded local workers backed by the durable SQLite queue."""
import logging
import sqlite3
from threading import Event, Thread

from filelock import FileLock, Timeout

LOGGER = logging.getLogger(__name__)


class InvestigationInterrupted(Exception):
    pass


class InvestigationWorkers:
    def __init__(self, store, runner, *, worker_count=2):
        if not 1 <= worker_count <= 4:
            raise ValueError("Use between one and four investigation workers.")
        self.store = store
        self.runner = runner
        self.worker_count = worker_count
        self.stopping = Event()
        self.threads = []
        self.lock = FileLock(str(store.path) + ".worker.lock", thread_local=False)

    def start(self):
        self.store.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.lock.acquire(timeout=0)
        except Timeout:
            raise RuntimeError("This investigation database already has an active server. Run a single server process per database.") from None
        try:
            self.store.initialize()
            self.store.recover_interrupted()
            self.stopping.clear()
            for number in range(self.worker_count):
                thread = Thread(target=self.work, name=f"investigation-{number}", daemon=True)
                self.threads.append(thread)
                thread.start()
        except Exception:
            self.stop()
            raise

    def stop(self):
        self.stopping.set()
        # Progress callbacks stop between provider calls; never release ownership
        # while an older thread could still submit a scan or modify the database.
        for thread in self.threads:
            thread.join()
        self.threads.clear()
        self.lock.release()

    def work(self):
        while not self.stopping.is_set():
            try:
                job = self.store.claim()
            except sqlite3.Error:
                LOGGER.error("Investigation queue is temporarily unavailable.")
                self.stopping.wait(1)
                continue
            if job is None:
                self.stopping.wait(0.2)
                continue
            try:
                def progress(snapshot):
                    self.store.save_progress(job["id"], snapshot)
                    if self.stopping.is_set():
                        raise InvestigationInterrupted()

                if self.stopping.is_set():
                    raise InvestigationInterrupted()
                evidence = self.runner(job["payload"], progress)
                self.store.complete(job["id"], evidence)
            except Exception as exc:
                # Exception text may contain provider credentials; do not persist it.
                try:
                    self.store.fail(job["id"], interrupted=isinstance(exc, InvestigationInterrupted))
                except sqlite3.Error:
                    LOGGER.error("Could not persist investigation outcome; startup recovery will retain saved progress.")
