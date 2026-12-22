"""Normalize saved Zeek conn.log JSON Lines into flow observations."""

from ipaddress import ip_address
import json
from math import isfinite
from pathlib import Path

from .analysis import InputError, _invalid_constant, _string, _uint16


def _endpoint(row, direction):
    host_field = f"id.{direction}_h"
    port_field = f"id.{direction}_p"
    host = _string(row.get(host_field), host_field)
    try:
        ip_address(host)
    except ValueError:
        raise InputError(f"{host_field} must be an IPv4 or IPv6 address") from None
    _uint16(row, port_field)
    return host, row[port_field]


def _observations(row, segment, line_number):
    if not isinstance(row, dict):
        raise InputError("expected a conn.log JSON object")
    transport = _string(row.get("proto"), "proto")
    if not transport.strip():
        raise InputError("proto must be a nonempty string")
    if transport not in ("tcp", "udp"):
        return

    orig = _endpoint(row, "orig")
    resp = _endpoint(row, "resp")
    timestamp = row.get("ts")
    if (
        type(timestamp) not in (int, float)
        or timestamp < 0
        or (isinstance(timestamp, float) and not isfinite(timestamp))
    ):
        raise InputError("ts must be a finite nonnegative Unix timestamp in seconds")

    flow = {
        "kind": "flow",
        "source": "zeek",
        "segment": segment,
        "transport": transport,
        "timestamp": timestamp,
    }
    if "uid" in row:
        flow["flow_id"] = _string(row["uid"], "uid")
    service = row.get("service")
    if service not in (None, "-"):
        flow["service"] = _string(service, "service")

    for direction, local, peer in (("orig", orig, resp), ("resp", resp, orig)):
        yield {
            **flow,
            "reference": f"conn[{line_number}].{direction}",
            "ip": local[0],
            "peer_ip": peer[0],
            "local_port": local[1],
            "peer_port": peer[1],
        }


def _decode_row(line):
    try:
        return json.loads(line, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        if line.startswith(("#separator", "#fields")) or (
            "\t" in line and line[0].isdigit()
        ):
            raise InputError("Zeek TSV is unsupported; expected conn.log JSON Lines") from None
        raise InputError("invalid conn.log JSON") from None


def load_zeek(path: Path, segment: str) -> list[dict]:
    """Load two observations per TCP or UDP connection in the supplied segment."""
    try:
        if not _string(segment, "segment").strip():
            raise InputError("segment must be a nonempty string")
    except InputError as error:
        raise InputError(f"{path}: {error}") from None

    observations = []
    try:
        # Decode each physical line separately so UTF-8 errors have a line number.
        with path.open("rb") as stream:
            for line_number, raw_line in enumerate(stream, 1):
                try:
                    line = raw_line.decode("utf-8").strip(" \t\r\n")
                    if line:
                        observations.extend(_observations(_decode_row(line), segment, line_number))
                except UnicodeDecodeError:
                    raise InputError(f"{path}:{line_number}: expected UTF-8 input") from None
                except InputError as error:
                    raise InputError(f"{path}:{line_number}: {error}") from None
    except OSError:
        raise InputError(f"{path}: could not read conn.log") from None
    return observations
