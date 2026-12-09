import requests
import os
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

def scan_url(url: str) -> dict:
    headers = {"x-apikey": API_KEY}

    # Step 1 — Submit the URL for scanning
    submit_response = requests.post(
        "https://www.virustotal.com/api/v3/urls",
        headers=headers,
        data={"url": url}
    )

    if submit_response.status_code != 200:
        return {"error": "Failed to submit URL", "status_code": submit_response.status_code, "details": submit_response.text}

    # Step 2 — Get the analysis ID
    analysis_id = submit_response.json()["data"]["id"]

    # Step 3 — Fetch the analysis result
    result_response = requests.get(
        f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
        headers=headers
    )

    if result_response.status_code != 200:
        return {"error": "Failed to fetch analysis", "status_code": result_response.status_code, "details": result_response.text}

    stats = result_response.json()["data"]["attributes"]["stats"]

    return {
        "source": "VirusTotal",
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0)
    }