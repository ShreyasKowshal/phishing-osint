import os
import time
from uuid import UUID

from collectors.common import collector, request_json, require_key, unavailable
from config import POLL_ATTEMPTS, POLL_INTERVAL


@collector("URLScan")
def scan_url(url, submit=False, visibility=None):
    if not submit:
        return unavailable("URLScan", "submission_disabled", "Fresh scan submissions are disabled.", status="skipped")
    headers = {"API-Key": require_key("URLSCAN_API_KEY"), "Content-Type": "application/json"}
    visibility = visibility if visibility is not None else os.getenv("URLSCAN_VISIBILITY", "private")
    if visibility not in {"private", "unlisted", "public"}:
        raise ValueError("Invalid URLScan visibility")
    submitted = request_json("POST", "https://urlscan.io/api/v1/scan/", headers=headers,
                             json={"url": url, "visibility": visibility})
    scan_id = str(UUID(submitted["uuid"]))
    # Fixed origin: never send API credentials to a URL supplied in a response.
    for attempt in range(POLL_ATTEMPTS):
        if attempt:
            time.sleep(POLL_INTERVAL)
        data = request_json("GET", f"https://urlscan.io/api/v1/result/{scan_id}/", headers=headers,
                            allowed_statuses=(404,))
        if data is None:
            continue
        if data.get("task", {}).get("uuid") != scan_id:
            raise ValueError("Unexpected scan result")
        overall = data["verdicts"]["overall"]
        if not isinstance(overall["malicious"], bool):
            raise ValueError("Missing verdict")
        return {"scan_id": scan_id, "scan_url": data["task"]["url"],
                "malicious": overall["malicious"], "score": overall.get("score"),
                "categories": overall.get("categories", []), "visibility": visibility,
                "screenshot": f"https://urlscan.io/screenshots/{scan_id}.png"}
    return unavailable("URLScan", "analysis_pending", "Scan is still processing; no verdict was assigned.",
                       status="pending", data={"scan_id": scan_id, "visibility": visibility})
