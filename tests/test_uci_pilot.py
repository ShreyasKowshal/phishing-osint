import csv
import io
import json
import zipfile

import pytest

from evaluation.core import EvaluationError
from evaluation.uci_pilot import MEMBER, main, sample_archive


def archive(tmp_path, rows):
    text = io.StringIO()
    writer = csv.writer(text)
    writer.writerow(["URL", "label"])
    writer.writerows(rows)
    path = tmp_path / "fixture.zip"
    with zipfile.ZipFile(path, "w") as file:
        file.writestr(MEMBER, text.getvalue())
        file.writestr("../../must-not-extract.txt", "not extracted")
    return path


def test_offline_sampler_preserves_official_label_mapping_and_provenance(tmp_path):
    rows = [(f"https://fixture{number}.com/", str(number % 2)) for number in range(12)]
    path = archive(tmp_path, rows)
    first = sample_archive(path, tmp_path / "one.json", per_class=2)
    second = sample_archive(path, tmp_path / "two.json", per_class=2)
    one, two = json.loads(first.read_text()), json.loads(second.read_text())
    for case in one["cases"]:
        number = int(case["url"].split("fixture")[1].split(".")[0])
        assert case["label"] == ("phishing" if number % 2 == 0 else "benign")
        assert "Original labeling timestamp unavailable" in case["label_source"]
        assert "CSV line" in case["label_source"]
    assert len(one["cases"]) == 4
    assert [(case["id"], case["url"]) for case in one["cases"]] == [(case["id"], case["url"]) for case in two["cases"]]
    assert "Archive SHA256" in one["description"]
    assert not (tmp_path / "must-not-extract.txt").exists()


@pytest.mark.parametrize("rows", [
    [("https://example.com/", "phishing")],
    [("https://example.com/", "0")] * 3 + [("https://example.org/", "1")] * 3,
    [("http://127.0.0.1/", "0"), ("http://127.0.0.2/", "0")],
])
def test_sampler_rejects_wrong_labels_or_insufficient_independent_domains(tmp_path, rows):
    path = archive(tmp_path, rows)
    with pytest.raises(EvaluationError):
        sample_archive(path, tmp_path / "bad.json", per_class=2)
    assert not (tmp_path / "bad.json").exists()


def test_sampler_preserves_existing_files_and_cli_hides_archive_details(tmp_path, capsys):
    output = tmp_path / "keep.json"
    output.write_text("keep")
    with pytest.raises(EvaluationError, match="not overwritten"):
        sample_archive(tmp_path / "missing.zip", output)
    assert output.read_text() == "keep"
    assert main(["--archive", str(tmp_path / "secret.zip"), "--output", str(tmp_path / "new.json")]) == 2
    assert "secret.zip" not in capsys.readouterr().err
