def calculate_risk_score(vt_result: dict, abuse_result: dict, gsb_result: dict, whois_result: dict, dns_result: dict) -> dict:
    score = 0
    flags = []

    # --- VirusTotal (max 40 points) ---
    if "error" not in vt_result:
        malicious = vt_result.get("malicious", 0)
        suspicious = vt_result.get("suspicious", 0)

        if malicious >= 10:
            score += 40
            flags.append(f"High detections on VirusTotal ({malicious} engines flagged it)")
        elif malicious >= 5:
            score += 25
            flags.append(f"Moderate detections on VirusTotal ({malicious} engines flagged it)")
        elif malicious >= 1:
            score += 15
            flags.append(f"Low detections on VirusTotal ({malicious} engines flagged it)")

        if suspicious >= 1:
            score += 5
            flags.append(f"Suspicious signals on VirusTotal ({suspicious} engines)")

    # --- Google Safe Browsing (max 30 points) ---
    if "error" not in gsb_result:
        if gsb_result.get("flagged"):
            score += 30
            threat_types = [t.get("threat_type") for t in gsb_result.get("threats", [])]
            flags.append(f"Google Safe Browsing flagged as: {', '.join(set(threat_types))}")

    # --- AbuseIPDB (max 15 points) ---
    if "error" not in abuse_result:
        abuse_score = abuse_result.get("abuse_score", 0)
        total_reports = abuse_result.get("total_reports", 0)

        if abuse_score >= 50:
            score += 15
            flags.append(f"High IP abuse score ({abuse_score}%) with {total_reports} reports")
        elif abuse_score >= 20:
            score += 10
            flags.append(f"Moderate IP abuse score ({abuse_score}%)")
        elif abuse_score >= 1:
            score += 5
            flags.append(f"Low IP abuse score ({abuse_score}%)")

    # --- WHOIS (max 10 points) ---
    if "error" not in whois_result:
        domain_age_days = whois_result.get("domain_age_days")

        if domain_age_days is not None:
            if domain_age_days < 30:
                score += 10
                flags.append(f"Very newly registered domain ({domain_age_days} days old)")
            elif domain_age_days < 90:
                score += 5
                flags.append(f"Recently registered domain ({domain_age_days} days old)")

    # --- DNS (max 5 points) ---
    if "error" not in dns_result:
        if not dns_result.get("has_mail_server"):
            score += 5
            flags.append("No MX records found — domain has no mail server (common in phishing domains)")

    # --- Cap score at 100 ---
    score = min(score, 100)

    # --- Risk label ---
    if score >= 75:
        label = "CRITICAL"
    elif score >= 50:
        label = "HIGH"
    elif score >= 25:
        label = "MEDIUM"
    else:
        label = "LOW"

    return {
        "score": score,
        "label": label,
        "flags": flags
    }