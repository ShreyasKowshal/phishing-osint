"""Record analysis age at collection time, independently of request success."""
from datetime import datetime, timezone


VT_MAX_ANALYSIS_AGE_DAYS = 30


def analysis_freshness(timestamp, *, observed_at=None, completed_new_scan=False):
    observed = observed_at or datetime.now(timezone.utc)
    quality = {"status": "unknown", "analysis_at": None, "checked_at": observed.isoformat(),
               "age_days": None, "max_age_days": VT_MAX_ANALYSIS_AGE_DAYS,
               "basis": "provider_analysis_timestamp"}
    if timestamp is None:
        if completed_new_scan:
            quality.update(status="fresh", basis="observed_new_scan_completion",
                           note="A newly submitted analysis was observed completed during this investigation; its provider analysis timestamp was not supplied.")
        else:
            quality.update(basis="missing_timestamp", note="VirusTotal did not supply an analysis timestamp; analysis age is unknown.")
        return quality
    try:
        if type(timestamp) is not int or timestamp <= 0:
            raise ValueError()
        analyzed = datetime.fromtimestamp(timestamp, timezone.utc)
        seconds = (observed - analyzed).total_seconds()
        if seconds < 0:
            raise ValueError()
    except (ValueError, OverflowError, OSError):
        quality.update(status="invalid", note="VirusTotal supplied an invalid or future analysis timestamp; analysis age cannot be trusted.")
        return quality
    fresh = seconds <= VT_MAX_ANALYSIS_AGE_DAYS * 86400
    quality.update(status="fresh" if fresh else "stale", analysis_at=analyzed.isoformat(),
                   age_days=round(seconds / 86400, 3),
                   note=(f"VirusTotal analysis is within the {VT_MAX_ANALYSIS_AGE_DAYS}-day evidence-age policy."
                         if fresh else f"VirusTotal analysis is older than the {VT_MAX_ANALYSIS_AGE_DAYS}-day evidence-age policy; retained historical findings do not establish current safety."))
    return quality
