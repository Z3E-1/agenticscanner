#!/usr/bin/env python3
"""Score saved fixture observations without importing or starting the scanner."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agenticscanner.evaluation import EvaluationError, evaluate_files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("observations", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.output and args.output.resolve() in {args.corpus.resolve(), args.observations.resolve()}:
        parser.error("output must not overwrite the input corpus or observations")
    try:
        report = evaluate_files(args.corpus, args.observations)
    except EvaluationError as exc:
        parser.error(str(exc))
    output = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if args.output:
        try:
            args.output.write_text(output, encoding="utf-8")
        except OSError as exc:
            parser.error(f"cannot write evaluation report: {exc}")
    else:
        print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
