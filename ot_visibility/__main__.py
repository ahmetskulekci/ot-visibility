"""Command-line entry point for OT Visibility."""

import argparse
import json
from pathlib import Path
import sys

from .analysis import InputError, analyze


def main():
    parser = argparse.ArgumentParser(description="Analyze offline OT visibility fixtures.")
    commands = parser.add_subparsers(dest="command", required=True)
    analyze_parser = commands.add_parser("analyze", help="analyze UTF-8 JSON fixtures")
    analyze_parser.add_argument("files", nargs="+", type=Path, metavar="FILE")
    args = parser.parse_args()

    try:
        report = analyze(args.files)
    except InputError as error:
        parser.exit(2, f"{parser.prog}: {error}\n")

    output = json.dumps(report, ensure_ascii=False, indent=2)
    sys.stdout.buffer.write((output + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
