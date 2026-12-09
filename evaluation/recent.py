"""Offline sampling of a frozen verified feed and official-site references."""
import argparse
import bz2
from datetime import timedelta
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import sys

from evaluation.core import EvaluationError, aware_time, read_json
from evaluation.pilot import Candidates, load_plan
from targets import normalize_url, target_details


FEED_SOURCE = "https://data.phishtank.com/data/online-valid.json.bz2"
REFERENCE_SOURCE = "https://www.usa.gov/agency-index"


class AgencyWebsites(HTMLParser):
    """Use explicit Website fields, excluding social/contact/navigation links."""
    def __init__(self):
        super().__init__()
        self.pending = False
        self.urls = []

    def handle_data(self, text):
        if text.strip() == "Website:":
            self.pending = True

    def handle_starttag(self, tag, attrs):
        if tag == "a" and self.pending:
            self.urls.append(dict(attrs).get("href", ""))
            self.pending = False


def source_file(directory, name, source):
    path = directory / name
    metadata = read_json(directory / (name + ".metadata.json"))
    if (metadata.get("source") != source or metadata.get("http_status") != 200 or
            metadata.get("sha256") != hashlib.sha256(path.read_bytes()).hexdigest()):
        raise EvaluationError("Source file or retrieval provenance does not match its recorded fingerprint.")
    try:
        aware_time(metadata["retrieved_at"])
    except (ValueError, TypeError, KeyError):
        raise EvaluationError("Source retrieval time must be recorded with a timezone.") from None
    return path, metadata


def build_candidates(source_dir, output, *, exclude_plan=None, per_class=20, seed=73):
    if type(per_class) is not int or not 2 <= per_class <= 20:
        raise EvaluationError("Choose 2 to 20 cases per class.")
    source_dir, output = Path(source_dir), Path(output)
    if output.exists():
        raise EvaluationError("Candidate output already exists; it was not overwritten.")
    feed_path, feed_meta = source_file(source_dir, "phishtank.json.bz2", FEED_SOURCE)
    reference_path, reference_meta = source_file(source_dir, "agencies.html", REFERENCE_SOURCE)
    with bz2.open(feed_path, "rb") as file:
        raw = file.read(80_000_001)
    if len(raw) > 80_000_000:
        raise EvaluationError("Phishing feed exceeds the bounded decompression size.")
    records = json.loads(raw)
    observed = aware_time(feed_meta["retrieved_at"])
    excluded = set()
    if exclude_plan is not None:
        old, _ = load_plan(exclude_plan)
        excluded.update(case.domain_group for case in old.cases)
    options = []
    for record in records:
        if record.get("verified") != "yes" or record.get("online") != "yes":
            continue
        try:
            verified = aware_time(record["verification_time"])
            if not observed - timedelta(days=7) <= verified <= observed:
                continue
            url = normalize_url(record["url"])
            identifier = str(record["phish_id"])
            if not identifier.isdigit():
                continue
        except (ValueError, KeyError, TypeError):
            continue
        options.append({"id": "phishtank-" + identifier, "url": url, "label": "phishing",
                        "labeled_at": verified.isoformat(),
                        "label_source": f"PhishTank verified=yes, online=yes in frozen public feed; report ID {identifier}, https://phishtank.org/phish_detail.php?phish_id={identifier}; verified {verified.isoformat()}, retrieved {observed.isoformat()}. External community label, not independent current analyst verification; may share upstream sources with reputation providers."})
    parser = AgencyWebsites()
    parser.feed(reference_path.read_text(encoding="utf-8"))
    for candidate in parser.urls:
        try:
            url = normalize_url(candidate)
        except (ValueError, TypeError):
            continue
        if not url.startswith("https://"):
            continue
        host, root, _ = target_details(url)
        # Keep a clearly specified official-reference class, not arbitrary links.
        if not (root or host).endswith((".gov", ".mil")):
            continue
        options.append({"id": "official-" + hashlib.sha256(url.encode()).hexdigest()[:12],
                        "url": url, "label": "benign", "labeled_at": reference_meta["retrieved_at"],
                        "label_source": f"Official agency website explicitly listed in Website field of {REFERENCE_SOURCE}, snapshot retrieved {reference_meta['retrieved_at']}. Benign reference based on official operator provenance, not a content safety audit. Only HTTPS .gov/.mil references; limited class diversity."})
    rank = lambda item: hashlib.sha256(f"{seed}|{item['url']}".encode()).digest()
    selected, groups, counts = [], set(excluded), {"phishing": 0, "benign": 0}
    for item in sorted(options, key=rank):
        host, root, _ = target_details(item["url"])
        group = root or host
        if group in groups or counts[item["label"]] >= per_class:
            continue
        selected.append(item)
        groups.add(group)
        counts[item["label"]] += 1
    if set(counts.values()) != {per_class}:
        raise EvaluationError("Not enough eligible distinct domains in the frozen sources.")
    document = {"schema_version": "1.0", "dataset_id": "recent-reference-seed-" + str(seed),
                "description": f"Current-feed/reference evaluation, seed {seed}, {per_class} cases/class, distinct registered domains excluding supplied prior plan. PhishTank verified online labels within 7 days of retrieval {feed_meta['retrieved_at']}; feed SHA256 {feed_meta['sha256']}. Official HTTPS .gov/.mil benign references from USAGov retrieved {reference_meta['retrieved_at']}; directory SHA256 {reference_meta['sha256']}. Source/class confounding and upstream intelligence overlap limit generalization; not representative production accuracy or independently verified current page safety.",
                "cases": sorted(selected, key=lambda item: item["id"])}
    Candidates.model_validate(document)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as file:
        json.dump(document, file, indent=2)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m evaluation.recent", description="Offline: prepare recent feed labels and official benign references from frozen source files.")
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--exclude-plan", type=Path)
    parser.add_argument("--per-class", type=int, default=20)
    parser.add_argument("--seed", type=int, default=73)
    args = parser.parse_args(argv)
    try:
        path = build_candidates(args.source_dir, args.output, exclude_plan=args.exclude_plan,
                                per_class=args.per_class, seed=args.seed)
    except (EvaluationError, ValueError, OSError, KeyError, TypeError) as error:
        print("Recent sample failed: " + (str(error) if isinstance(error, EvaluationError) else "Could not validate the frozen sources; no target URLs are printed."), file=sys.stderr)
        return 2
    print("Published feed labels and official-site references; limited class diversity and possible intelligence overlap.")
    print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
