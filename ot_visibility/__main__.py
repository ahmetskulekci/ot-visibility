"""Command-line entry point for OT Visibility."""

import argparse
import json
from pathlib import Path
import sys

from .analysis import InputError, analyze, analyze_sources, validate_capture_id


def _canonical_paths(paths, source):
    if paths is None:
        return []
    if isinstance(paths, Path):
        paths = (paths,)

    try:
        resolved = sorted({path.resolve() for path in paths})
    except (OSError, RuntimeError, ValueError):
        raise InputError(f"{source}: could not resolve input path") from None

    unique = []
    seen = set()
    for path in resolved:
        try:
            stat = path.stat()
        except OSError:
            # Let the adapter report the read failure with its usual detail.
            unique.append(path)
            continue
        # Resolved paths can still refer to the same file through hard links.
        identity = (stat.st_dev, stat.st_ino)
        if identity not in seen:
            seen.add(identity)
            unique.append(path)
    return unique


def _load_compare_input(loader, path, label, *args):
    try:
        return loader(path, *args)
    except InputError as error:
        detail = str(error).removeprefix(f"{path}:").lstrip()
        raise InputError(f"{label}: {detail}") from None


def compare(compose_path, atomics_path, segment, pcap_path=None, zeek_path=None, capture_id=None):
    """Compare one Compose network with scalar paths or sequences of saved inputs."""
    if capture_id is not None:
        validate_capture_id(capture_id)

    pcap_paths = _canonical_paths(pcap_path, "pcap")
    zeek_paths = _canonical_paths(zeek_path, "zeek")
    if capture_id is not None:
        if not pcap_paths and not zeek_paths:
            raise InputError("--capture-id requires --pcap or --zeek")
        if len(pcap_paths) > 1 or len(zeek_paths) > 1:
            raise InputError("--capture-id is ambiguous with multiple distinct PCAP or Zeek inputs")
    atomics_paths = _canonical_paths(atomics_path, "atomics")

    try:
        from .compose import load_compose
    except ModuleNotFoundError as error:
        if error.name != "yaml":
            raise
        raise InputError("Compose support requires pip install '.[compose]'") from error

    topology = _load_compare_input(load_compose, compose_path, "compose")
    if segment not in topology["segments"]:
        available = ", ".join(topology["segments"]) or "(none)"
        raise InputError(f"unknown Compose network {segment!r}; available: {available}")
    sources = [("compose", {"devices": topology["devices"], "observations": []})]
    if atomics_paths:
        from .atomics import load_atomics

        for position, path in enumerate(atomics_paths, start=1):
            label = f"atomics-{position}"
            observations = _load_compare_input(load_atomics, path, label, segment)
            if len(atomics_paths) > 1:
                for observation in observations:
                    observation["reference"] = f"file[{position}].{observation['reference']}"
            sources.append((label, {"devices": [], "observations": observations}))

    capture_inputs = []
    if pcap_paths:
        try:
            from .pcap import load_pcap
        except ModuleNotFoundError as error:
            if error.name != "dpkt":
                raise
            raise InputError("PCAP support requires pip install '.[pcap]'") from error

        capture_inputs.append(("pcap", pcap_paths, load_pcap))
    if zeek_paths:
        from .zeek import load_zeek

        capture_inputs.append(("zeek", zeek_paths, load_zeek))
    for source, paths, loader in capture_inputs:
        for position, path in enumerate(paths, start=1):
            label = f"{source}-{position}"
            observations = _load_compare_input(loader, path, label, segment)
            scope = label if len(paths) > 1 else capture_id
            if scope is not None:
                for observation in observations:
                    observation["capture_id"] = scope
            sources.append((label, {"devices": [], "observations": observations}))
    if len(sources) == 1:
        raise InputError("provide at least one of --atomics, --pcap or --zeek")

    report = analyze_sources(sources, same_pcap=len(pcap_paths) == 1)
    report["export_segment"] = segment
    report["unaddressed_topology"] = topology["unaddressed"]
    declared_addresses = {
        (device["segment"], device["id"]): {
            field: device[field] for field in ("ip", "ipv6", "mac") if field in device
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
    compare_parser.add_argument(
        "--atomics", action="append", type=Path, metavar="FILE", help="AtomICS asset export (repeatable)",
    )
    compare_parser.add_argument(
        "--pcap", action="append", type=Path, metavar="FILE", help="Ethernet PCAP or PCAPNG (repeatable)",
    )
    compare_parser.add_argument(
        "--zeek", action="append", type=Path, metavar="FILE", help="Zeek conn.log in JSON Lines (repeatable)",
    )
    compare_parser.add_argument(
        "--segment", required=True, metavar="NETWORK",
        help="logical Compose network represented by the observation files",
    )
    compare_parser.add_argument(
        "--capture-id", metavar="ID", help="capture label for at most one PCAP and one Zeek input",
    )
    args = parser.parse_args()

    try:
        if args.command == "analyze":
            report = analyze(args.files)
        else:
            report = compare(
                args.compose, args.atomics, args.segment, args.pcap, args.zeek, args.capture_id,
            )
    except InputError as error:
        parser.exit(2, f"{parser.prog}: {error}\n")

    output = json.dumps(report, ensure_ascii=False, indent=2)
    sys.stdout.buffer.write((output + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
