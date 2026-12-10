"""Offline, bounded pilot sampling from the official UCI PhiUSIIL archive."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import heapq
import io
import json
from pathlib import Path
import sys
import zipfile

from evaluation.core import EvaluationError
from targets import normalize_url, target_details


SOURCE = "https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset"
MEMBER = "PhiUSIIL_Phishing_URL_Dataset.csv"
LABELS = {"0": "phishing", "1": "benign"}  # Official UCI convention.


def sample_archive(archive_path, output_path, *, per_class=6, seed=42):
    if type(per_class) is not int or not 2 <= per_class <= 20:
        raise EvaluationError("Choose 2 to 20 cases per class.")
    archive_path, output_path = Path(archive_path), Path(output_path)
    if output_path.exists():
        raise EvaluationError("Candidate file already exists; it was not overwritten.")
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    pools = {label: [] for label in LABELS.values()}
    pool_limit = max(200, per_class * 20)
    with zipfile.ZipFile(archive_path) as archive:
        # Read a fixed member in place: do not extract paths or use HTML/features.
        if archive.getinfo(MEMBER).file_size > 100_000_000:
            raise EvaluationError("Unexpected uncompressed dataset size.")
        with archive.open(MEMBER) as file:
            reader = csv.DictReader(io.TextIOWrapper(file, encoding="utf-8-sig"))
            if not {"URL", "label"}.issubset(reader.fieldnames or []):
                raise EvaluationError("Archive is missing the official URL/label columns.")
            for number, row in enumerate(reader, start=2):
                if row["label"] not in LABELS:
                    raise EvaluationError("Unexpected dataset label; expected official 0=phishing, 1=benign.")
                label = LABELS[row["label"]]
                rank = int.from_bytes(hashlib.sha256(f"{seed}|{row['URL']}".encode("utf-8")).digest(), "big")
                item = (-rank, -number, row["URL"], label)
                if len(pools[label]) < pool_limit:
                    heapq.heappush(pools[label], item)
                elif item > pools[label][0]:
                    heapq.heapreplace(pools[label], item)
    selected, domains, urls = [], set(), set()
    counts = {label: 0 for label in pools}
    recorded = datetime.now(timezone.utc).isoformat()
    for _, negative_row, raw_url, label in sorted(sum(pools.values(), []), reverse=True):
        if counts[label] == per_class:
            continue
        try:
            url = normalize_url(raw_url)
            host, root, _ = target_details(url)
        except (ValueError, TypeError):
            continue
        group = root or host
        if group in domains or url in urls:
            continue
        row = -negative_row
        selected.append({"id": f"uci967-row-{row}", "url": url, "label": label,
                         "label_source": f"Prasad & Chandra (2024), PhiUSIIL, UCI 967, CC BY 4.0; {SOURCE}; CSV line {row}; official label {0 if label == 'phishing' else 1}. Imported published historical label, not current analyst verification. Original labeling timestamp unavailable; labeled_at records import time.",
                         "labeled_at": recorded})
        domains.add(group)
        urls.add(url)
        counts[label] += 1
    if any(count != per_class for count in counts.values()):
        raise EvaluationError("Insufficient eligible independent domains in the bounded candidate pool.")
    document = {"schema_version": "1.0", "dataset_id": f"uci967-pilot-seed-{seed}",
                "description": f"Historical-label pilot: {per_class} URLs per class from UCI PhiUSIIL (Prasad & Chandra, 2024), CC BY 4.0. Archive SHA256 {digest}. Deterministic URL-hash sampling seed {seed}, pool {pool_limit}/class, one URL per registered domain/IP. Label sources may overlap provider intelligence; current lookups differ in time from historical labels. This small convenience sample is not representative detection accuracy.",
                "cases": sorted(selected, key=lambda case: case["id"])}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8") as file:
        json.dump(document, file, indent=2)
    return output_path


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m evaluation.uci_pilot",
                                     description="Offline: sample published historical labels from a local official UCI archive.")
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--per-class", type=int, default=6)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)
    try:
        path = sample_archive(args.archive, args.output, per_class=args.per_class, seed=args.seed)
    except (EvaluationError, OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print("Import failed: " + (str(error) if isinstance(error, EvaluationError) else "Could not read the expected dataset archive or preserve output."), file=sys.stderr)
        return 2
    print("Historical published labels imported; not current analyst verification.")
    print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
