from datetime import datetime, timedelta, timezone

import pytest

from evidence_quality import analysis_freshness


NOW = datetime(2026, 12, 9, tzinfo=timezone.utc)


@pytest.mark.parametrize("age,status", [(0, "fresh"), (30, "fresh"), (30.0001, "stale"), (1500, "stale")])
def test_analysis_age_policy_has_an_explicit_boundary(age, status):
    stamp = int((NOW - timedelta(days=age)).timestamp())
    result = analysis_freshness(stamp, observed_at=NOW)
    assert result["status"] == status
    assert result["max_age_days"] == 30
    assert result["checked_at"] == NOW.isoformat()
    assert result["analysis_at"] is not None


@pytest.mark.parametrize("timestamp", [True, "123", 0, -1, 10**100, int(NOW.timestamp()) + 1])
def test_bad_or_future_provider_dates_never_satisfy_freshness(timestamp):
    result = analysis_freshness(timestamp, observed_at=NOW)
    assert result["status"] == "invalid"
    assert result["age_days"] is None


def test_missing_timestamp_is_unknown_but_newly_observed_completion_has_provenance():
    assert analysis_freshness(None, observed_at=NOW)["status"] == "unknown"
    new = analysis_freshness(None, observed_at=NOW, completed_new_scan=True)
    assert new["status"] == "fresh"
    assert new["analysis_at"] is None  # Do not invent a provider timestamp.
    assert new["basis"] == "observed_new_scan_completion"
