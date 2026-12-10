from collectors.common import collector, request_json, require_key


@collector("Google Safe Browsing")
def check_url(url):
    key = require_key("GOOGLE_SAFE_BROWSING_API_KEY")
    payload = {"client": {"clientId": "phishing-osint", "clientVersion": "0.2"},
               "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                              "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    data = request_json("POST", "https://safebrowsing.googleapis.com/v4/threatMatches:find",
                        params={"key": key}, json=payload)
    matches = data.get("matches", [])
    if not isinstance(matches, list):
        raise ValueError("Invalid threat matches")
    return {"flagged": bool(matches), "threats": [
        {"threat_type": match["threatType"], "platform": match.get("platformType"),
         "url": match.get("threat", {}).get("url")} for match in matches]}
