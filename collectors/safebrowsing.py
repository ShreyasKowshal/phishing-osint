import requests
import os
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")

def check_url(url: str) -> dict:
    payload = {
        "client": {
            "clientId": "phishing-osint",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    response = requests.post(
        f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEY}",
        json=payload
    )

    if response.status_code != 200:
        return {"error": "Failed to fetch Safe Browsing data", "status_code": response.status_code, "details": response.text}

    data = response.json()
    matches = data.get("matches", [])

    if not matches:
        return {
            "source": "Google Safe Browsing",
            "flagged": False,
            "threats": []
        }

    threats = [
        {
            "threat_type": m.get("threatType"),
            "platform": m.get("platformType"),
            "url": m.get("threat", {}).get("url")
        }
        for m in matches
    ]

    return {
        "source": "Google Safe Browsing",
        "flagged": True,
        "threats": threats
    }
