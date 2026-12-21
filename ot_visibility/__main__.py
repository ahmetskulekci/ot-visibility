"""Command-line entry point for OT Visibility."""

import argparse
import json
from pathlib import Path
import sys

from .analysis import InputError, analyze, analyze_sources


def compare(compose_path, atomics_path, segment, pcap_path=None, zeek_path=None):
    try:
        from .compose import load_compose
    except ModuleNotFoundError as error:
        if error.name != "yaml":
            raise
        raise InputError("Compose support requires pip install '.[compose]'") from error

    topology = load_compose(compose_path)
    if segment not in topology["segments"]:
        available = ", ".join(topology["segments"]) or "(none)"
        raise InputError(f"unknown Compose network {segment!r}; available: {available}")
    sources = [(compose_path, {"devices": topology["devices"], "observations": []})]
    if atomics_path is not None:
        from .atomics import load_atomics

        sources.append((atomics_path, {"devices": [], "observations": load_atomics(atomics_path, segment)}))
    if pcap_path is not None:
        try:
            from .pcap import load_pcap
        except ModuleNotFoundError as error:
            if error.name != "dpkt":
                raise
            raise InputError("PCAP support requires pip install '.[pcap]'") from error

        sources.append((pcap_path, {"devices": [], "observations": load_pcap(pcap_path, segment)}))
    if zeek_path is not None:
        from .zeek import load_zeek

        sources.append((zeek_path, {"devices": [], "observations": load_zeek(zeek_path, segment)}))
    if len(sources) == 1:
        raise InputError("provide at least one of --atomics, --pcap or --zeek")

    report = analyze_sources(sources, same_pcap=pcap_path is not None)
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
    compare_parser = commands.add_parser("compare", help="compare Compose to saved network observations")
    compare_parser.add_argument("--compose", required=True, type=Path, metavar="FILE")
    compare_parser.add_argument("--atomics", type=Path, metavar="FILE", help="AtomICS asset export")
    compare_parser.add_argument("--pcap", type=Path, metavar="FILE", help="Ethernet PCAP or PCAPNG")
    compare_parser.add_argument("--zeek", type=Path, metavar="FILE", help="Zeek conn.log in JSON Lines")
    compare_parser.add_argument(
        "--segment", required=True, metavar="NETWORK",
        help="logical Compose network represented by the observation files",
    )
    args = parser.parse_args()

    try:
        if args.command == "analyze":
            report = analyze(args.files)
        else:
            report = compare(args.compose, args.atomics, args.segment, args.pcap, args.zeek)
    except InputError as error:
        parser.exit(2, f"{parser.prog}: {error}\n")

    output = json.dumps(report, ensure_ascii=False, indent=2)
    sys.stdout.buffer.write((output + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
