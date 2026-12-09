import pytest
import requests


@pytest.fixture(autouse=True)
def no_live_intelligence_requests(monkeypatch):
    """Tests must not consume API quotas, publish URLs, or use real credentials."""
    def blocked(*args, **kwargs):
        raise AssertionError("Unexpected live provider request")
    monkeypatch.setattr(requests, "request", blocked)
