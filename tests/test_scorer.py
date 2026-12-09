import pytest

from collectors.common import result, unavailable
from scorer import SCORING_MODEL_VERSION, calculate_risk_score


def evidence():
    return {
        "virustotal": result("VirusTotal", data={"malicious": 0, "suspicious": 0}),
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
