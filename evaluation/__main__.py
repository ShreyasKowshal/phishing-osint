"""Run with python -m evaluation --manifest ... --output-dir ..."""
import argparse
from pathlib import Path
import sys

from evaluation.core import EvaluationError, evaluate_manifest, percentage, write_outputs
from evaluation.demo import create_demo


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m evaluation", description="Evaluate frozen JSON investigation reports without making provider requests.")
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--manifest", type=Path, help="Labeled manifest JSON; report paths stay inside its directory.")
    inputs.add_argument("--demo", action="store_true", help="Generate clearly labeled synthetic pipeline cases, not an accuracy benchmark.")
    parser.add_argument("--output-dir", type=Path, required=True, help="Write HTML/JSON summaries here. Use a new directory for each synthetic demo.")
    parser.add_argument("--threshold", type=int, default=25, help="Score threshold (0-100); default 25. Inconclusive reports always abstain.")
    args = parser.parse_args(argv)
    try:
        if not 0 <= args.threshold <= 100:
            raise EvaluationError("Threshold must be from 0 to 100.")
        manifest = create_demo(args.output_dir) if args.demo else args.manifest
        evaluation, inputs = evaluate_manifest(manifest, threshold=args.threshold)
        paths = write_outputs(evaluation, args.output_dir, protected_paths=inputs)
    except (EvaluationError, OSError) as error:
        message = str(error) if isinstance(error, EvaluationError) else "Could not read or write evaluation files."
        print("Evaluation failed: " + message, file=sys.stderr)
        return 2
    if evaluation["dataset"]["kind"] == "synthetic":
        print("SYNTHETIC DEMONSTRATION ONLY - not real-world accuracy or performance evidence.")
    else:
        print("User-labeled dataset; labels have not been independently verified.")
    sample = evaluation["sample"]
    print(f"Cases: {sample['total']}; decided: {sample['decided']}; abstained: {sample['abstained']}; coverage: {percentage(sample['decision_coverage'])}")
    for path in paths:
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
