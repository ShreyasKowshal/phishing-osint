import requests
import os
import time
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("URLSCAN_API_KEY")

def scan_url(url: str) -> dict:
    headers = {
        "API-Key": API_KEY,
        "Content-Type": "application/json"
    }

    payload = {
        "url": url,
        "visibility": "public"
    }

    # Step 1 — Submit URL for scanning
    submit_response = requests.post(
        "https://urlscan.io/api/v1/scan/",
        headers=headers,
        json=payload
    )

    if submit_response.status_code != 200:
        return {"error": "Failed to submit URL to URLScan", "status_code": submit_response.status_code, "details": submit_response.text}

    response_data = submit_response.json()
    result_url = response_data.get("api")
    uuid = response_data.get("uuid")

    print(f"Scan submitted. UUID: {uuid}")

    # Step 2 — Wait for scan to complete
    print("Waiting for URLScan to complete...")
    time.sleep(20)

    # Step 3 — Fetch results with auth headers
    result_response = requests.get(result_url, headers=headers)

    if result_response.status_code != 200:
        return {"error": "Failed to fetch URLScan results", "status_code": result_response.status_code, "details": result_response.text}

    data = result_response.json()

    return {
        "source": "URLScan",
        "scan_url": data.get("task", {}).get("url"),
        "malicious": data.get("verdicts", {}).get("overall", {}).get("malicious"),
        "score": data.get("verdicts", {}).get("overall", {}).get("score"),
        "categories": data.get("verdicts", {}).get("overall", {}).get("categories", []),
        "screenshot": data.get("task", {}).get("screenshotURL")
    }