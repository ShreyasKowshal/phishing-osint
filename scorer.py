"""Conservative, explainable heuristics; a score is not a phishing probability."""

SCORING_MODEL_VERSION = "heuristic-1.1"


def calculate_risk_score(collectors):
    score, flags, contributions = 0, [], []

    def add(source, points, explanation):
        nonlocal score
        score += points
        flags.append(explanation)
        contributions.append({"source": source, "points": points, "explanation": explanation})

    vt = collectors["virustotal"]
    gsb = collectors["google_safe_browsing"]
    whois = collectors["whois"]
    abuse = collectors["abuseipdb"]
    vt_completed = vt["status"] == "completed"
    vt_freshness = vt["data"].get("freshness") or {}
    available = {
        "virustotal": vt_completed and vt_freshness.get("status") == "fresh",
        "google_safe_browsing": gsb["status"] == "completed",
        "abuseipdb": abuse["status"] == "completed",
    }
    if not (whois["status"] == "skipped" and whois["error"]["code"] == "not_applicable"):
        available["whois"] = whois["status"] == "completed" and whois["data"].get("domain_age_days") is not None
    # Historical positive findings remain warning signals; old negative findings
    # cannot satisfy current scoring coverage.
    if vt_completed:
        malicious = vt["data"]["malicious"]
        points = 40 if malicious >= 10 else 25 if malicious >= 5 else 15 if malicious >= 1 else 0
        if points:
            add("virustotal", points, f"VirusTotal: {malicious} engines reported malicious findings.")
        suspicious = vt["data"]["suspicious"]
        if suspicious:
            add("virustotal", 5, f"VirusTotal: {suspicious} engines reported suspicious findings.")
    if available["google_safe_browsing"] and gsb["data"]["flagged"]:
        threats = sorted({entry["threat_type"] for entry in gsb["data"]["threats"]})
        add("google_safe_browsing", 30, "Safe Browsing flagged: " + ", ".join(threats))
    # Preserve positive evidence from partial IP lookups without calling the coverage complete.
    completed_ips = [check["data"] for check in abuse["data"].get("checks", {}).values() if check["status"] == "completed"]
    if completed_ips:
        worst = max(completed_ips, key=lambda check: check["abuse_score"])
        reputation = worst["abuse_score"]
        points = 15 if reputation >= 50 else 10 if reputation >= 20 else 5 if reputation >= 1 else 0
        if points:
            add("abuseipdb", points, f"Associated IP {worst['ip']} has an abuse reputation score of {reputation}%; shared hosting can affect this signal.")
    if available.get("whois"):
        age = whois["data"]["domain_age_days"]
        if age < 90:
            add("whois", 10 if age < 30 else 5, f"Domain registration age is {age} days.")
    # Missing MX is shown as context, not evidence that a website is phishing.
    completed = sum(available.values())
    sufficient = all(available.values())
    label = "CRITICAL" if score >= 75 else "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
    # Do not reassure when important evidence is unavailable. Strong positive evidence remains visible.
    if not sufficient and score < 25:
        label = "INCONCLUSIVE"
    notes = []
    if vt_completed and not available["virustotal"]:
        notes.append(vt_freshness.get("note") or "VirusTotal analysis freshness is unrecorded; current negative evidence is unavailable.")
    return {"model_version": SCORING_MODEL_VERSION, "score": min(score, 100), "label": label, "flags": flags, "contributions": contributions,
            "evidence_notes": notes,
            "coverage": {"completed": completed, "applicable": len(available),
                         "missing": [source for source, ready in available.items() if not ready]},
            "assessment_status": "complete" if sufficient else "partial",
            "explanation": "Rule-based evidence score, not a probability or a guarantee of safety. Missing sources can hide additional risk."}
