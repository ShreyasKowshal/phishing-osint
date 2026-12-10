import pytest
from pydantic import ValidationError

from main import InvestigateRequest
from targets import target_details


@pytest.mark.parametrize("url,hostname,root", [
    (" HTTPS://Login.Example.CO.UK:8443/account#section ", "login.example.co.uk", "example.co.uk"),
    ("https://a.b.example.com/", "a.b.example.com", "example.com"),
    ("https://bücher.de/", "xn--bcher-kva.de", "xn--bcher-kva.de"),
    ("https://example.com./", "example.com", "example.com"),
    ("https://8.8.8.8/", "8.8.8.8", None),
    ("https://[2606:4700:4700::1111]:8443/", "2606:4700:4700::1111", None),
])
def test_normalizes_target(url, hostname, root):
    request = InvestigateRequest(url=url)
    assert target_details(request.url)[:2] == (hostname, root)
    assert "#" not in request.url
    assert request.ip is None
    assert request.submit_scans is False


@pytest.mark.parametrize("url", [
    "example.com", "ftp://example.com/", "javascript:alert(1)", "https://",
    "https://user:password@example.com/", "https://user@example.com/",
    "http://localhost/", "http://127.0.0.1/", "http://192.168.1.1/",
    "http://[::1]/", "https://example.com:99999/", "https://example.com:abc/",
    "https://example.com\n/path", "https://example.com\\@evil.com/",
    "https://co.uk/", "http://2130706433/", "http://0x7f000001/", "http://224.0.0.1/",
    None, 123, "https://-invalid.com/",
])
def test_rejects_invalid_or_nonpublic_targets(url):
    with pytest.raises(ValidationError):
        InvestigateRequest(url=url)


@pytest.mark.parametrize("ip", ["not-an-ip", "127.0.0.1", "192.168.1.1", "::1", "224.0.0.1"])
def test_optional_ip_requires_public_address(ip):
    with pytest.raises(ValidationError):
        InvestigateRequest(url="https://example.com", ip=ip)
