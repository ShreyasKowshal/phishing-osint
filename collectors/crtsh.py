import requests

def check_domain(domain: str) -> dict:
    try:
        response = requests.get(
            f"https://crt.sh/?q={domain}&output=json",
            timeout=10,
            headers={"User-Agent": "Mozilla/5.0"}
        )

        if response.status_code != 200:
            return {
                "error": "Failed to fetch crt.sh data",
                "status_code": response.status_code,
                "details": response.text
            }

        data = response.json()

        if not data:
            return {
                "source": "crt.sh",
                "certificates_found": 0,
                "issuers": [],
                "earliest_cert": None
            }

        issuers = list(set([entry.get("issuer_name") for entry in data if entry.get("issuer_name")]))
        dates = sorted([entry.get("not_before") for entry in data if entry.get("not_before")])

        return {
            "source": "crt.sh",
            "certificates_found": len(data),
            "issuers": issuers[:5],
            "earliest_cert": dates[0] if dates else None
        }

    except requests.exceptions.Timeout:
        return {"error": "crt.sh request timed out"}
    except requests.exceptions.ConnectionError:
        return {"error": "crt.sh connection failed"}
    except Exception as e:
        return {"error": f"Unexpected error: {str(e)}"}
    