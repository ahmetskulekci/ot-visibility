"""Normalize saved AtomICS Asset Register JSON into inventory observations."""

from pathlib import Path

from .analysis import InputError, _addresses, _read_json, _string, _uint16


_TEXT_FIELDS = ("hostname", "vendor", "first_seen", "last_seen")
_LIST_FIELDS = ("sources", "services_protocols", "versioning")


def _asset_observations(asset, segment, reference):
    if not isinstance(asset, dict):
        raise InputError("expected an asset object")

    addresses = {
        field: asset[field]
        for field in ("ip", "mac")
        if asset.get(field) not in (None, "")
    }
    _addresses(addresses)
    scope = {"segment": segment, "source": "atomics", **addresses}
    inventory = {**scope, "reference": reference, "kind": "asset"}

    for field in _TEXT_FIELDS:
        value = asset.get(field)
        if value is not None:
            _string(value, field)
            if value:
                inventory[field] = value

    for field in _LIST_FIELDS:
        values = asset.get(field)
        if values is None:
            continue
        if not isinstance(values, list):
            raise InputError(f"{field} must be an array of strings")
        for value in values:
            _string(value, field)
        if values:
            inventory[field] = values

    yield inventory

    ports = asset.get("ports", [])
    if not isinstance(ports, list):
        raise InputError("ports must be an array")
    for index, port in enumerate(ports):
        try:
            if not isinstance(port, dict):
                raise InputError("expected a port object")
            _uint16(port, "port")
            label = port.get("service")
            yield {
                **scope,
                "reference": f"{reference}.ports[{index}]",
                "kind": "port",
                "port": port["port"],
                "label": "" if label is None else _string(label, "service"),
            }
        except InputError as error:
            raise InputError(f"ports[{index}]: {error}") from error


def load_atomics(path: Path, segment: str) -> list[dict]:
    """Load one export associated with the supplied logical network."""
    if not _string(segment, "segment").strip():
        raise InputError("segment must be a nonempty string")
    assets = _read_json(path)
    if not isinstance(assets, list):
        raise InputError(f"{path}: expected a top-level JSON array")

    observations = []
    for index, asset in enumerate(assets):
        reference = f"asset[{index}]"
        try:
            observations.extend(_asset_observations(asset, segment, reference))
        except InputError as error:
            raise InputError(f"{path}: {reference}: {error}") from error
    return observations
