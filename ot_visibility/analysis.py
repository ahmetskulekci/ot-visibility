"""Validate fixtures and attribute observations to declared devices."""

from collections import defaultdict
from ipaddress import ip_address
import json
from math import isfinite
import re

from .flows import summarize_flows
from .goose import verifies_goose


class InputError(ValueError):
    """A fixture cannot be read or violates the input contract."""


_ADDRESS_FIELDS = ("ip", "mac")
_MAC_ADDRESS = re.compile(
    r"(?:[0-9a-f]{2}(?::[0-9a-f]{2}){5}|[0-9a-f]{2}(?:-[0-9a-f]{2}){5}"
    r"|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}|[0-9a-f]{12})",
    re.ASCII | re.IGNORECASE,
)
_OBSERVED_FIELDS = {
    "port": ("port", "label"),
    "arp": (),
    "asset": ("hostname", "vendor", "first_seen", "last_seen", "sources", "services_protocols", "versioning"),
    "ethernet": ("ethertype",),
    "flow": ("peer_ip", "transport", "local_port", "peer_port", "flow_id", "service"),
}


def _read_json(path):
    try:
        with path.open(encoding="utf-8") as stream:
            return json.load(stream, parse_constant=_invalid_constant)
    except OSError as error:
        raise InputError(f"{path}: {error.strerror}") from error
    except UnicodeDecodeError as error:
        raise InputError(f"{path}: expected UTF-8 input") from error
    except json.JSONDecodeError as error:
        raise InputError(
            f"{path}:{error.lineno}:{error.colno}: {error.msg}"
        ) from error
    except InputError as error:
        raise InputError(f"{path}: {error}") from error
    except (ValueError, RecursionError) as error:
        raise InputError(f"{path}: could not decode JSON: {error}") from error


def _read_fixture(path):
    fixture = _read_json(path)
    if not isinstance(fixture, dict):
        raise InputError(f"{path}: expected a JSON object")
    return fixture


def _invalid_constant(token):
    raise InputError(f"{token} is not a JSON value")


def _string(value, field):
    if not isinstance(value, str):
        raise InputError(f"{field} must be a string")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise InputError(f"{field} must contain valid Unicode") from error
    return value


def validate_capture_id(value):
    capture_id = _string(value, "capture_id")
    if not capture_id.strip():
        raise InputError("capture_id must be a nonempty string")
    return capture_id


def _addresses(row):
    addresses = {}
    if "ip" in row:
        value = _string(row["ip"], "ip")
        try:
            addresses["ip"] = ip_address(value)
        except ValueError as error:
            raise InputError("ip must be an IPv4 or IPv6 address") from error
    if "mac" in row:
        value = _string(row["mac"], "mac")
        if not _MAC_ADDRESS.fullmatch(value):
            raise InputError("mac must be a 48-bit MAC address")
        addresses["mac"] = bytes.fromhex(re.sub(r"[:.\-]", "", value))
    if not addresses:
        raise InputError("ip or mac is required")
    return addresses


def _device_addresses(row):
    addresses = _addresses(row)
    if "ipv6" in row:
        value = _string(row["ipv6"], "ipv6")
        try:
            ipv6 = ip_address(value)
        except ValueError as error:
            raise InputError("ipv6 must be an IPv6 address") from error
        if ipv6.version != 6:
            raise InputError("ipv6 must be an IPv6 address")
        if "ip" not in addresses or addresses["ip"].version != 4:
            raise InputError("ipv6 requires an IPv4 address in ip")
        addresses["ipv6"] = ipv6
    return addresses


def _uint16(row, field):
    value = row.get(field)
    if type(value) is not int or not 0 <= value <= 0xFFFF:
        raise InputError(f"{field} must be an integer from 0 to 65535")


def _device_key(row, segment):
    device_id = _string(row.get("id"), "id")
    _string(row.get("role"), "role")
    protocols = row.get("declared_protocols")
    if not isinstance(protocols, list):
        raise InputError("declared_protocols must be an array of strings")
    for protocol in protocols:
        _string(protocol, "declared_protocols entry")
    return segment, device_id


def _observation_key(row, segment):
    source = _string(row.get("source"), "source")
    reference = _string(row.get("reference"), "reference")
    capture_id = validate_capture_id(row["capture_id"]) if "capture_id" in row else ""
    kind = _string(row.get("kind"), "kind")
    if kind == "port":
        _uint16(row, "port")
        _string(row.get("label"), "label")
    elif kind == "arp":
        if "ip" not in row or "mac" not in row:
            raise InputError("arp requires both ip and mac")
    elif kind == "asset":
        for field in ("hostname", "vendor", "first_seen", "last_seen"):
            if field in row:
                _string(row[field], field)
        for field in ("sources", "services_protocols", "versioning"):
            if field in row:
                if not isinstance(row[field], list):
                    raise InputError(f"{field} must be an array of strings")
                for value in row[field]:
                    _string(value, field)
    elif kind == "ethernet":
        _uint16(row, "ethertype")
        if "frame_hex" in row:
            _string(row["frame_hex"], "frame_hex")
    elif kind == "flow":
        try:
            ip_address(_string(row.get("peer_ip"), "peer_ip"))
        except ValueError as error:
            raise InputError("peer_ip must be an IPv4 or IPv6 address") from error
        if row.get("transport") not in ("tcp", "udp"):
            raise InputError("transport must be tcp or udp")
        _uint16(row, "local_port")
        _uint16(row, "peer_port")
        for field in ("flow_id", "service"):
            if field in row:
                _string(row[field], field)
    else:
        raise InputError("kind must be port, arp, asset, ethernet or flow")
    if "timestamp" in row:
        timestamp = row["timestamp"]
        if (
            type(timestamp) not in (int, float)
            or timestamp < 0
            or (type(timestamp) is float and not isfinite(timestamp))
        ):
            raise InputError("timestamp must be a finite, nonnegative number")
    return segment, source, capture_id, reference


def _collect(path, fixture, field, records, get_key, get_addresses):
    rows = fixture.get(field)
    if not isinstance(rows, list):
        raise InputError(f"{path}: {field} must be an array")

    for index, row in enumerate(rows):
        try:
            if not isinstance(row, dict):
                raise InputError("expected an object")
            segment = _string(row.get("segment"), "segment")
            addresses = get_addresses(row)
            key = get_key(row, segment)
            if key in records:
                previous, _ = records[key]
                if json.dumps(row, sort_keys=True) != json.dumps(previous, sort_keys=True):
                    raise InputError("conflicting reuse of record key")
            else:
                records[key] = (row, addresses)
        except InputError as error:
            raise InputError(f"{path}: {field}[{index}]: {error}") from error


def _match(segment, observed_addresses, address_index, devices):
    hits = [
        address_index.get((segment, address), set())
        for address in observed_addresses.values()
    ]
    # Conflicting identifiers leave the observation unattributed.
    if len(hits) == 2 and all(hits) and hits[0].isdisjoint(hits[1]):
        return None

    ip = observed_addresses.get("ip")
    mac = observed_addresses.get("mac")
    ip_field = "ipv6" if ip is not None and ip.version == 6 else "ip"
    compatible = []
    for key in set().union(*hits):
        _, declared_addresses = devices[key]
        # A single-stack declaration still constrains a candidate found by MAC.
        declared_ip = declared_addresses.get(ip_field, declared_addresses.get("ip", ip))
        if ip is not None and declared_ip != ip:
            continue
        if mac is not None and declared_addresses.get("mac", mac) != mac:
            continue
        compatible.append(key)
    return compatible[0] if len(compatible) == 1 else None


def _pcap_arp_attribution(observations, address_index, devices, same_pcap):
    """Link a captured MAC only when ARP evidence in its capture is unambiguous."""
    ips_by_mac = defaultdict(set)
    macs_by_ip = defaultdict(set)
    for (segment, source, capture_id, _), (observation, addresses) in observations.items():
        if source != "pcap" or observation["kind"] != "arp":
            continue
        if not capture_id and not same_pcap:
            continue
        ip, mac = addresses["ip"], addresses["mac"]
        ips_by_mac[segment, capture_id, mac].add(ip)
        macs_by_ip[segment, capture_id, ip].add(mac)

    matches = {}
    for (segment, capture_id, mac), ips in ips_by_mac.items():
        if len(ips) != 1 or (segment, mac) in address_index:
            continue
        ip, = ips
        if len(macs_by_ip[segment, capture_id, ip]) != 1:
            continue
        key = _match(segment, {"ip": ip, "mac": mac}, address_index, devices)
        if key is not None:
            matches[segment, capture_id, mac] = key
    return matches


def analyze(paths):
    """Return the stable report for the supplied fixture paths."""
    return analyze_sources((path, _read_fixture(path)) for path in paths)


def analyze_sources(sources, *, same_pcap=False):
    """Compare normalized device declarations and observations."""
    devices = {}
    observations = {}
    for path, fixture in sources:
        _collect(path, fixture, "devices", devices, _device_key, _device_addresses)
        _collect(path, fixture, "observations", observations, _observation_key, _addresses)

    address_index = defaultdict(set)
    device_rows = {}
    for key, (device, addresses) in sorted(devices.items()):
        segment, device_id = key
        for address in addresses.values():
            address_index[segment, address].add(key)
        device_rows[key] = {
            "id": device_id,
            "segment": segment,
            "expected_role": device["role"],
            "declared_protocols": device["declared_protocols"],
            "observed_traffic": [],
            "verified_protocols": [],
        }

    arp_attribution = _pcap_arp_attribution(observations, address_index, devices, same_pcap)
    unmatched = []
    goose_evidence = defaultdict(list)
    for (segment, source, capture_id, reference), (observation, addresses) in sorted(
        observations.items()
    ):
        kind = observation["kind"]
        fields = ("segment", "source", "reference", "kind", "timestamp", "capture_id", *_ADDRESS_FIELDS)
        fields += _OBSERVED_FIELDS[kind]
        evidence = {field: observation[field] for field in fields if field in observation}
        key = _match(segment, addresses, address_index, devices)
        if key is None and source == "pcap" and kind == "ethernet" and "ip" not in addresses:
            key = arp_attribution.get((segment, capture_id, addresses.get("mac")))
            if key is not None:
                evidence["attribution"] = "same_capture_arp"
        if key is None:
            unmatched.append(evidence)
            continue

        device_rows[key]["observed_traffic"].append(evidence)
        if kind == "ethernet" and verifies_goose(
            observation.get("frame_hex"), addresses.get("mac"), observation["ethertype"]
        ):
            proof = {"source": source, "reference": reference}
            if capture_id:
                proof["capture_id"] = capture_id
            goose_evidence[key].append(proof)

    for key, evidence in goose_evidence.items():
        device_rows[key]["verified_protocols"].append(
            {"protocol": "GOOSE", "evidence": evidence}
        )

    for device in device_rows.values():
        flows = summarize_flows(device["observed_traffic"])
        if flows:
            device["observed_flows"] = flows

    return {
        "schema_version": 1,
        "devices": list(device_rows.values()),
        "unmatched_observations": unmatched,
    }
