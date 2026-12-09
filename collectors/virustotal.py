import base64
import time
from urllib.parse import quote

from collectors.common import collector, nonnegative_int, request_json, require_key, unavailable
from config import POLL_ATTEMPTS, POLL_INTERVAL
from evidence_quality import analysis_freshness


def _stats(attributes):
    stats = attributes["stats"]
    parsed = {name: nonnegative_int(stats[name]) for name in ("malicious", "suspicious", "harmless", "undetected")}
    if sum(parsed.values()) == 0:
        raise ValueError("No engine verdicts available")
    return parsed


@collector("VirusTotal")
def scan_url(url, submit=False):
    headers = {"x-apikey": require_key("VIRUSTOTAL_API_KEY")}
    if not submit:
        identifier = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        data = request_json("GET", f"https://www.virustotal.com/api/v3/urls/{identifier}",
                            headers=headers, allowed_statuses=(404,))
        if data is None:
            return unavailable("VirusTotal", "not_found", "No existing URL report was found.")
        attrs = data["data"]["attributes"]
        return {**_stats({"stats": attrs["last_analysis_stats"]}),
                "analysis_date": attrs.get("last_analysis_date"), "mode": "existing_report",
                "freshness": analysis_freshness(attrs.get("last_analysis_date"))}
    submitted = request_json("POST", "https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": url})
    analysis_id = submitted["data"]["id"]
    for attempt in range(POLL_ATTEMPTS):
        if attempt:
            time.sleep(POLL_INTERVAL)
        attrs = request_json("GET", f"https://www.virustotal.com/api/v3/analyses/{quote(analysis_id, safe='')}",
                             headers=headers)["data"]["attributes"]
        if attrs["status"] == "completed":
            return {**_stats(attrs), "analysis_id": analysis_id, "mode": "new_scan",
                    "analysis_date": attrs.get("date"),
                    "freshness": analysis_freshness(attrs.get("date"), completed_new_scan=True)}
        if attrs["status"] not in {"queued", "in-progress"}:
            raise ValueError("Unknown analysis state")
    return unavailable("VirusTotal", "analysis_pending", "Analysis has not completed; no verdict was assigned.",
                       status="pending", data={"analysis_id": analysis_id})
