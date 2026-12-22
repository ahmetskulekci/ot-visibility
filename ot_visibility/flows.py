"""Summarize attributed directional flow evidence by capture."""

from collections import defaultdict
from ipaddress import ip_address


def summarize_flows(observed_traffic):
    """Group one device's ordered traffic rows without changing the raw evidence."""
    groups = defaultdict(list)
    for observation in observed_traffic:
        if observation["kind"] != "flow":
            continue
        local_ip = observation.get("ip")
        capture_id = observation.get("capture_id", "")
        # A MAC-only observation has no local IP. A capture without an ID is source-scoped.
        key = (
            str(ip_address(local_ip)) if local_ip is not None else "",
            str(ip_address(observation["peer_ip"])),
            observation["transport"],
            observation["local_port"],
            observation["peer_port"],
            capture_id,
            "" if capture_id else observation["source"],
        )
        groups[key].append(observation)

    return [_summarize_group(key, observations) for key, observations in sorted(groups.items())]


def _summarize_group(key, observations):
    ip, peer_ip, transport, local_port, peer_port, capture_id, _ = key
    timestamps = [row["timestamp"] for row in observations if "timestamp" in row]
    hints = {
        row["service"]
        for row in observations
        if row.get("service", "").strip() not in ("", "-")
    }
    flow = {
        "ip": ip or None,
        "peer_ip": peer_ip,
        "transport": transport,
        "local_port": local_port,
        "peer_port": peer_port,
        "sources": sorted({row["source"] for row in observations}),
        "service_hints": sorted(hints),
        "evidence": [
            {field: row[field] for field in ("source", "reference", "capture_id") if field in row}
            for row in observations
        ],
    }
    if capture_id:
        flow["capture_id"] = capture_id
    if timestamps:
        flow["first_seen"] = min(timestamps)
        flow["last_seen"] = max(timestamps)
    return flow
