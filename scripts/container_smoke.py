"""Keyless, localhost-only runtime/persistence check used by container CI."""
import argparse
import json
from pathlib import Path
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def request_json(base, route, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    request = Request(base + route, data=data, headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=3) as response:
        return json.load(response)


def wait_ready(base):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            request_json(base, "/configuration")
            return
        except (URLError, TimeoutError):
            time.sleep(0.25)
    raise RuntimeError("Local container did not become ready.")


def check_report(base, job):
    report = request_json(base, f"/investigations/{job['id']}/report?format=json")
    if report["investigation"] != job:
        raise RuntimeError("Export differs from the saved investigation.")
    return report["snapshot_sha256"]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify a keyless test container, then verify persistence after restart.")
    parser.add_argument("phase", choices=("create", "verify"))
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--state-file", type=Path, default=Path("/app/data/smoke-state.json"))
    args = parser.parse_args(argv)
    parsed = urlsplit(args.base_url)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"} or
            parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}):
        parser.error("Use an HTTP localhost base URL without credentials, query, or path.")
    base = args.base_url.rstrip("/")
    wait_ready(base)
    if args.phase == "create":
        if args.state_file.exists():
            raise RuntimeError("Smoke baseline already exists; use a new disposable test volume.")
        # IP literal skips DNS/RDAP/CT. No API keys and --network none ensure
        # reputation providers cannot be contacted or scans submitted.
        job = request_json(base, "/investigations", {"url": "https://8.8.8.8/", "submit_scans": False})
        deadline = time.monotonic() + 15
        while job["state"] in {"queued", "running"} and time.monotonic() < deadline:
            time.sleep(0.1)
            job = request_json(base, f"/investigations/{job['id']}")
        if job["state"] != "completed" or job["result"]["risk"]["label"] != "INCONCLUSIVE":
            raise RuntimeError("Expected a completed keyless investigation with an inconclusive assessment.")
        for source in ("virustotal", "google_safe_browsing"):
            if job["result"]["collectors"][source]["error"]["code"] != "missing_api_key":
                raise RuntimeError("Run this smoke check in a keyless test container.")
        baseline = {"job": job, "snapshot_sha256": check_report(base, job)}
        args.state_file.parent.mkdir(parents=True, exist_ok=True)
        with args.state_file.open("x", encoding="utf-8") as file:
            json.dump(baseline, file)
        print("PASS: keyless job completed, report matches, baseline saved.")
    else:
        baseline = json.loads(args.state_file.read_text(encoding="utf-8"))
        job = request_json(base, f"/investigations/{baseline['job']['id']}")
        if job != baseline["job"] or check_report(base, job) != baseline["snapshot_sha256"]:
            raise RuntimeError("Saved evidence changed or was lost across restart.")
        print("PASS: complete saved job and report fingerprint survived restart unchanged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
