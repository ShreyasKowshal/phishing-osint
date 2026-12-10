from ipaddress import ip_address

from collectors.common import collector, nonnegative_int, request_json, require_key
from targets import public_ip


@collector("AbuseIPDB")
def check_ip(ip):
    if not public_ip(ip):
        raise ValueError("Only public IP reputation lookups are supported")
    key = require_key("ABUSEIPDB_API_KEY")
    data = request_json("GET", "https://api.abuseipdb.com/api/v2/check",
                        headers={"Key": key, "Accept": "application/json"},
                        params={"ipAddress": ip, "maxAgeInDays": 90})["data"]
    if ip_address(data["ipAddress"]) != ip_address(ip):
        raise ValueError("Provider returned reputation for a different IP")
    score = nonnegative_int(data["abuseConfidenceScore"])
    if score > 100:
        raise ValueError("Invalid reputation score")
    return {"ip": str(ip_address(ip)), "abuse_score": score,
            "total_reports": nonnegative_int(data["totalReports"]),
            "country": data.get("countryCode"), "isp": data.get("isp"), "is_tor": data.get("isTor")}
