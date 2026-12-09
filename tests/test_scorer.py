import pytest

from collectors.common import result, unavailable
from scorer import SCORING_MODEL_VERSION, calculate_risk_score


def evidence():
    return {
        "virustotal": result("VirusTotal", data={"malicious": 0, "suspicious": 0, "freshness": {"status": "fresh"}}),
        "google_safe_browsing": result("Google Safe Browsing", data={"flagged": False, "threats": []}),
        "whois": result("WHOIS/RDAP", data={"domain_age_days": 365}),
        "abuseipdb": result("AbuseIPDB", data={"checks": {"8.8.8.8": result("AbuseIPDB", data={"ip": "8.8.8.8", "abuse_score": 0})}}),
    }


@pytest.mark.parametrize("detections,points", [(0, 0), (1, 15), (4, 15), (5, 25), (9, 25), (10, 40)])
def test_vt_thresholds_and_explanation(detections, points):
    collectors = evidence()
    collectors["virustotal"]["data"]["malicious"] = detections
    score = calculate_risk_score(collectors)
    assert score["model_version"] == SCORING_MODEL_VERSION
    assert score["score"] == points
    assert sum(item["points"] for item in score["contributions"]) == points


def test_strong_positive_evidence_is_preserved_with_missing_source():
    collectors = evidence()
    collectors["virustotal"]["data"].update(malicious=10, suspicious=2)
    collectors["google_safe_browsing"]["data"] = {"flagged": True, "threats": [{"threat_type": "SOCIAL_ENGINEERING"}]}
    collectors["whois"] = unavailable("WHOIS/RDAP", "timeout", "Timed out")
    score = calculate_risk_score(collectors)
    assert score["score"] == 75
    assert score["label"] == "CRITICAL"
    assert score["assessment_status"] == "partial"


def test_unknown_domain_age_is_missing_evidence():
    collectors = evidence()
    collectors["whois"]["data"]["domain_age_days"] = None
    score = calculate_risk_score(collectors)
    assert score["label"] == "INCONCLUSIVE"
    assert score["coverage"]["missing"] == ["whois"]


def test_full_score_is_capped_and_explainable():
    collectors = evidence()
    collectors["virustotal"]["data"].update(malicious=20, suspicious=5)
    collectors["google_safe_browsing"]["data"] = {"flagged": True, "threats": [{"threat_type": "MALWARE"}]}
    collectors["whois"]["data"]["domain_age_days"] = 2
    collectors["abuseipdb"]["data"]["checks"]["8.8.8.8"]["data"]["abuse_score"] = 100
    score = calculate_risk_score(collectors)
    assert score["score"] == 100
    assert score["label"] == "CRITICAL"


@pytest.mark.parametrize("status", ["stale", "unknown", "invalid", None])
def test_old_or_undated_negative_analysis_cannot_support_a_low_assessment(status):
    collectors = evidence()
    if status is None:
        del collectors["virustotal"]["data"]["freshness"]
    else:
        collectors["virustotal"]["data"]["freshness"] = {"status": status, "note": "Analysis age needs review."}
    risk = calculate_risk_score(collectors)
    assert risk["score"] == 0
    assert risk["label"] == "INCONCLUSIVE"
    assert risk["coverage"]["missing"] == ["virustotal"]
    assert risk["evidence_notes"]


def test_historical_positive_findings_keep_their_warning_and_partial_coverage():
    collectors = evidence()
    collectors["virustotal"]["data"].update(malicious=12, freshness={"status": "stale", "note": "Historical report."})
    risk = calculate_risk_score(collectors)
    assert risk["score"] == 40 and risk["label"] == "MEDIUM"
    assert risk["assessment_status"] == "partial"
    assert risk["evidence_notes"] == ["Historical report."]
