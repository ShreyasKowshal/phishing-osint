import bz2
import hashlib
import json

import pytest

from evaluation.core import EvaluationError
from evaluation.pilot import load_plan, prepare
from evaluation.recent import FEED_SOURCE, REFERENCE_SOURCE, AgencyWebsites, build_candidates


def save_source(folder, name, content, source):
    (folder / name).write_bytes(content)
    metadata = {"source": source, "http_status": 200, "sha256": hashlib.sha256(content).hexdigest(),
                "retrieved_at": "2026-12-09T10:00:00+00:00"}
    (folder / (name + ".metadata.json")).write_text(json.dumps(metadata))


@pytest.fixture
def frozen_sources(tmp_path):
    folder = tmp_path / "sources"
    folder.mkdir()
    # Invented offline labels and references for importer tests only.
    records = [{"phish_id": number, "url": f"https://fixture{number}.com/", "verified": "yes", "online": "yes",
                "verification_time": "2026-12-08T10:00:00+00:00"} for number in range(6)]
    records += [{**records[0], "phish_id": 99, "url": "https://old-fixture.com/", "verification_time": "2020-01-01T00:00:00+00:00"},
                {**records[0], "phish_id": 100, "url": "https://future-fixture.com/", "verification_time": "2027-01-01T00:00:00+00:00"},
                {**records[0], "phish_id": 101, "url": "https://unverified-fixture.com/", "verified": "no"}]
    save_source(folder, "phishtank.json.bz2", bz2.compress(json.dumps(records).encode()), FEED_SOURCE)
    html = '<a href="https://navigation.gov/">Navigation</a>' + ''.join(
        f'<p>Website:</p><a href="https://fixture{number}.gov/">Official fixture</a>' for number in range(6))
    html += '<p>Website:</p><a href="https://untrusted.example/">Other link</a>'
    save_source(folder, "agencies.html", html.encode(), REFERENCE_SOURCE)
    return folder


def test_recent_sample_is_offline_balanced_and_uses_only_eligible_labels(frozen_sources, tmp_path):
    first = build_candidates(frozen_sources, tmp_path / "one.json", per_class=2)
    second = build_candidates(frozen_sources, tmp_path / "two.json", per_class=2)
    assert first.read_bytes() == second.read_bytes()
    document = json.loads(first.read_text())
    assert len(document["cases"]) == 4
    assert sum(case["label"] == "phishing" for case in document["cases"]) == 2
    assert all("verified=yes" in case["label_source"] for case in document["cases"] if case["label"] == "phishing")
    assert not any(value in first.read_text() for value in ("old-fixture", "future-fixture", "unverified-fixture", "navigation.gov", "untrusted.example"))
    plan, _ = load_plan(prepare(first, tmp_path / "pilot"))
    assert len({case.domain_group for case in plan.cases}) == 4


def test_prior_plan_domains_are_excluded(frozen_sources, tmp_path):
    previous = build_candidates(frozen_sources, tmp_path / "first.json", per_class=2)
    old_plan = prepare(previous, tmp_path / "old")
    old, _ = load_plan(old_plan)
    next_path = build_candidates(frozen_sources, tmp_path / "next.json", exclude_plan=old_plan, per_class=2)
    new, _ = load_plan(prepare(next_path, tmp_path / "new"))
    assert not {case.domain_group for case in old.cases} & {case.domain_group for case in new.cases}


def test_changed_source_is_rejected_before_output(frozen_sources, tmp_path):
    with (frozen_sources / "agencies.html").open("a") as file:
        file.write("changed")
    with pytest.raises(EvaluationError, match="fingerprint"):
        build_candidates(frozen_sources, tmp_path / "bad.json", per_class=2)
    assert not (tmp_path / "bad.json").exists()


def test_output_is_preserved(frozen_sources, tmp_path):
    output = tmp_path / "keep.json"
    output.write_text("keep")
    with pytest.raises(EvaluationError, match="not overwritten"):
        build_candidates(frozen_sources, output)
    assert output.read_text() == "keep"


def test_reference_parser_ignores_contact_and_navigation_fields():
    parser = AgencyWebsites()
    parser.feed('<a href="https://nav.gov/">Nav</a><p>Website:</p><a href="https://official.gov/">Site</a><p>Contact:</p><a href="https://contact.gov/">Contact</a>')
    assert parser.urls == ["https://official.gov/"]
