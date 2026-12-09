import requests
import os
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("ABUSEIPDB_API_KEY")

def check_ip(ip: str) -> dict:
    headers = {
        "Key": API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    response = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers=headers,
        params=params
    )

    if response.status_code != 200:
        return {"error": "Failed to fetch AbuseIPDB data", "status_code": response.status_code, "details": response.text}

    data = response.json()["data"]

    return {
        "source": "AbuseIPDB",
        "ip": data.get("ipAddress"),
        "abuse_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "is_tor": data.get("isTor")
    }
