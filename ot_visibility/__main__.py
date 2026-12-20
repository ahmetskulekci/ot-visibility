"""Command-line entry point for OT Visibility."""

import argparse
import json
from pathlib import Path
import sys

from .analysis import InputError, analyze, analyze_sources


def compare(compose_path, atomics_path, segment):
    try:
        from .compose import load_compose
    except ModuleNotFoundError as error:
        if error.name != "yaml":
            raise
        raise InputError("Compose support requires pip install '.[compose]'") from error

    from .atomics import load_atomics

    topology = load_compose(compose_path)
    if segment not in topology["segments"]:
        available = ", ".join(topology["segments"]) or "(none)"
        raise InputError(f"unknown Compose network {segment!r}; available: {available}")
    observations = load_atomics(atomics_path, segment)
    report = analyze_sources((
        (compose_path, {"devices": topology["devices"], "observations": []}),
        (atomics_path, {"devices": [], "observations": observations}),
    ))
    report["export_segment"] = segment
    report["unaddressed_topology"] = topology["unaddressed"]
    declared_addresses = {
        (device["segment"], device["id"]): {
            field: device[field] for field in ("ip", "mac") if field in device
        }
        for device in topology["devices"]
    }
    for device in report["devices"]:
        device["topology_addresses"] = declared_addresses[device["segment"], device["id"]]
        if device["observed_traffic"]:
            device["visibility"] = "observed"
        elif device["segment"] == segment:
            device["visibility"] = "not_in_export"
        else:
            device["visibility"] = "outside_export_segment"
    return report


def main():
    parser = argparse.ArgumentParser(description="Analyze saved OT topology and observation files.")
    commands = parser.add_subparsers(dest="command", required=True)
    analyze_parser = commands.add_parser("analyze", help="analyze UTF-8 JSON fixtures")
    analyze_parser.add_argument("files", nargs="+", type=Path, metavar="FILE")
    compare_parser = commands.add_parser("compare", help="compare Compose to an AtomICS export")
    compare_parser.add_argument("--compose", required=True, type=Path, metavar="FILE")
    compare_parser.add_argument("--atomics", required=True, type=Path, metavar="FILE")
    compare_parser.add_argument(
        "--segment", required=True, metavar="NETWORK",
        help="logical Compose network represented by the export",
    )
    args = parser.parse_args()

    try:
        if args.command == "analyze":
            report = analyze(args.files)
        else:
            report = compare(args.compose, args.atomics, args.segment)
    except InputError as error:
        parser.exit(2, f"{parser.prog}: {error}\n")

    output = json.dumps(report, ensure_ascii=False, indent=2)
    sys.stdout.buffer.write((output + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
