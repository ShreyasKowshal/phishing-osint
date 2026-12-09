from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
import urllib.parse

from collectors.virustotal import scan_url as vt_scan
from collectors.abuseipdb import check_ip
from collectors.safebrowsing import check_url as gsb_check
from collectors.whois_lookup import lookup as whois_lookup
from collectors.dns_lookup import lookup as dns_lookup
from collectors.crtsh import check_domain
from collectors.urlscan import scan_url as urlscan_scan
from scorer import calculate_risk_score

app = FastAPI(title="Phishing OSINT Investigator")
app.mount("/static", StaticFiles(directory="static"), name="static")

class InvestigateRequest(BaseModel):
    url: str
    ip: str

def extract_root_domain(domain: str) -> str:
    parts = domain.split(".")
    if len(parts) > 2:
        return ".".join(parts[-2:])
    return domain

@app.get("/")
def root():
    return FileResponse("static/index.html")

@app.post("/investigate")
def investigate(request: InvestigateRequest):
    url = request.url
    ip = request.ip

    domain = urllib.parse.urlparse(url).netloc
    root_domain = extract_root_domain(domain)

    vt = vt_scan(url)
    abuse = check_ip(ip)
    gsb = gsb_check(url)
    whois = whois_lookup(root_domain)
    dns = dns_lookup(domain)
    crt = check_domain(root_domain)
    urlscan = urlscan_scan(url)

    risk = calculate_risk_score(vt, abuse, gsb, whois, dns)

    return {
        "url": url,
        "domain": domain,
        "root_domain": root_domain,
        "ip": ip,
        "risk": risk,
        "collectors": {
            "virustotal": vt,
            "abuseipdb": abuse,
            "google_safe_browsing": gsb,
            "whois": whois,
            "dns": dns,
            "crtsh": crt,
            "urlscan": urlscan
        }
    }
