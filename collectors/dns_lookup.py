import requests

def lookup(domain: str) -> dict:
    try:
        record_types = ["A", "MX", "NS", "TXT"]
        results = {}

        for record_type in record_types:
            response = requests.get(
                f"https://cloudflare-dns.com/dns-query",
                headers={"Accept": "application/dns-json"},
                params={"name": domain, "type": record_type},
                timeout=10
            )

            if response.status_code == 200:
                data = response.json()
                answers = data.get("Answer", [])
                results[record_type] = [a.get("data") for a in answers]
            else:
                results[record_type] = []

        has_mx = len(results.get("MX", [])) > 0

        return {
            "source": "Cloudflare DNS",
            "domain": domain,
            "A": results.get("A", []),
            "MX": results.get("MX", []),
            "NS": results.get("NS", []),
            "TXT": results.get("TXT", []),
            "has_mail_server": has_mx
        }

    except requests.exceptions.Timeout:
        return {"error": "DNS lookup timed out"}
    except Exception as e:
        return {"error": f"Unexpected error: {str(e)}"}
    