"""Read static topology declarations from a local Compose YAML file."""

from ipaddress import ip_address
from pathlib import Path

import yaml

from .analysis import InputError, _MAC_ADDRESS


class _ComposeLoader(yaml.SafeLoader):
    def resolve(self, kind, value, implicit):
        tag = super().resolve(kind, value, implicit)
        # YAML 1.1 can read a colon-delimited numeric MAC as a base-60 integer.
        if tag == "tag:yaml.org,2002:int" and ":" in value and _MAC_ADDRESS.fullmatch(value):
            return "tag:yaml.org,2002:str"
        return tag


def _read_yaml(path):
    try:
        return yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        location = f":{mark.line + 1}:{mark.column + 1}" if mark is not None else ""
        raise InputError(f"{path}{location}: invalid Compose YAML") from None
    except UnicodeError:
        raise InputError(f"{path}: expected UTF-8 Compose YAML") from None
    except OSError:
        raise InputError(f"{path}: could not read Compose file") from None
    except (AttributeError, IndexError, KeyError, ValueError, OverflowError, RecursionError):
        # Invalid explicitly tagged scalars can raise built-in exceptions in PyYAML.
        raise InputError(f"{path}: invalid Compose YAML") from None


def _mapping(value, field):
    if not isinstance(value, dict):
        raise InputError(f"{field} must be a mapping")
    return value


def _names(values, field):
    if any(not isinstance(value, str) or not value for value in values):
        raise InputError(f"{field} names must be nonempty strings")
    return values


def _attachments(service):
    networks = service.get("networks")
    if isinstance(networks, list):
        networks = dict.fromkeys(_names(networks, "service networks"))
    elif networks is not None:
        networks = _mapping(networks, "service networks")
        _names(networks, "service networks")
    return networks or {"default": None}


def _declarations(service):
    extension = service.get("x-ot-visibility")
    if extension is None:
        return {}
    declaration = _mapping(extension, "x-ot-visibility")
    role = declaration.get("role", "unknown")
    protocols = declaration.get("protocols", [])
    if not isinstance(role, str):
        raise InputError("x-ot-visibility role must be a string")
    if not isinstance(protocols, list) or any(not isinstance(p, str) for p in protocols):
        raise InputError("x-ot-visibility protocols must be a list of strings")
    metadata = {}
    if "role" in declaration:
        metadata["role"] = role
    if "protocols" in declaration:
        metadata["declared_protocols"] = protocols
    return metadata


def _static_ip(value, version):
    if isinstance(value, str) and "%" not in value:
        try:
            if ip_address(value).version == version:
                return value
        except ValueError:
            pass
    return None


def _static_mac(value):
    if isinstance(value, str) and _MAC_ADDRESS.fullmatch(value):
        return value
    return None


def load_compose(path: Path) -> dict:
    """Return Compose devices, unaddressed attachments and logical segments."""
    project = _mapping(_read_yaml(path), "Compose document")
    services = _mapping(project.get("services", {}), "services")
    networks = _mapping(project.get("networks", {}), "top-level networks")
    segments = set(_names(networks, "top-level network"))
    devices = []
    unaddressed = []

    for name in sorted(_names(services, "service")):
        service = _mapping(services[name], "service definition")
        metadata = _declarations(service)
        if "network_mode" in service:
            unaddressed.append({
                "id": name, "segment": None, "reason": "network_mode has no mapped segment",
                **metadata,
            })
            continue

        attachments = _attachments(service)
        service_mac = _static_mac(service.get("mac_address")) if len(attachments) == 1 else None
        segments.update(attachments)

        for segment, settings in sorted(attachments.items()):
            settings = {} if settings is None else _mapping(settings, "network attachment")
            ipv4 = _static_ip(settings.get("ipv4_address"), 4)
            ipv6 = _static_ip(settings.get("ipv6_address"), 6)
            ip = ipv4 or ipv6
            mac = _static_mac(settings.get("mac_address")) or service_mac
            row = {"id": name, "segment": segment}
            if ip is None and mac is None:
                unaddressed.append(dict(row, reason="no usable static IP or MAC address", **metadata))
                continue
            row.update(
                role=metadata.get("role", "unknown"),
                declared_protocols=list(metadata.get("declared_protocols", [])),
            )
            if ip is not None:
                row["ip"] = ip
            if ipv4 is not None and ipv6 is not None:
                row["ipv6"] = ipv6
            if mac is not None:
                row["mac"] = mac
            devices.append(row)

    return {"devices": devices, "unaddressed": unaddressed, "segments": sorted(segments)}
