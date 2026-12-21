"""Read-only recognition of Ethernet GOOSE frames."""

from binascii import unhexlify


_GOOSE_ETHERTYPE = 0x88B8
_ETHERNET_HEADER_SIZE = 14
_VLAN_ETHERTYPE = 0x8100
_GOOSE_HEADER_SIZE = 8
_MANDATORY_TAGS = (0x80, 0x81, 0x82, *range(0x84, 0x8B), 0xAB)


def _tlv(data, offset):
    """Read a BER identifier and its short-form, definite-length value."""
    if offset >= len(data):
        raise ValueError("missing BER identifier")
    tag = data[offset]
    offset += 1
    if tag in (0x00, 0x20):
        raise ValueError("reserved BER identifier")
    if tag & 0x1F == 0x1F:
        if offset >= len(data) or data[offset] & 0x7F == 0:
            raise ValueError("invalid BER high-tag number")
        if data[offset] < 0x1F:
            raise ValueError("nonminimal BER high-tag number")
        while offset < len(data) and data[offset] & 0x80:
            offset += 1
        if offset >= len(data):
            raise ValueError("incomplete BER high-tag number")
        offset += 1

    if offset >= len(data):
        raise ValueError("missing BER length")
    length = data[offset]
    if length & 0x80:
        raise ValueError("unsupported BER length")
    start = offset + 1
    end = start + length
    if end > len(data):
        raise ValueError("truncated BER value")
    return tag, data[start:end], end


def _element_count(data):
    count = 0
    offset = 0
    while offset < len(data):
        tag, value, offset = _tlv(data, offset)
        if tag & 0x20:
            _element_count(value)
        count += 1
    return count


def _valid_apdu(apdu):
    try:
        tag, body, end = _tlv(apdu, 0)
        if tag != 0x61 or end != len(apdu):
            return False

        fields = {}
        offset = 0
        while offset < len(body):
            tag, value, offset = _tlv(body, offset)
            if tag in fields:
                return False
            fields[tag] = value

        expected_tags = _MANDATORY_TAGS
        if 0x83 in fields:
            expected_tags = (*expected_tags[:3], 0x83, *expected_tags[3:])
        if tuple(fields) != expected_tags:
            return False

        if not fields[0x80] or not fields[0x82] or len(fields[0x84]) != 8:
            return False
        if any(len(fields[tag]) != 1 for tag in (0x87, 0x89)):
            return False
        for tag in (0x81, 0x85, 0x86, 0x88, 0x8A):
            value = fields[tag]
            if not value or value[0] & 0x80:
                return False

        return _element_count(fields[0xAB]) == int.from_bytes(fields[0x8A], "big")
    except ValueError:
        return False


def verifies_goose(frame_hex, source_mac, ethertype):
    """Check frame headers and the synthetic GOOSE APDU for verification."""
    if frame_hex is None or source_mac is None or ethertype != _GOOSE_ETHERTYPE:
        return False
    try:
        frame = unhexlify(frame_hex)
    except ValueError:
        return False

    offset = _ETHERNET_HEADER_SIZE
    if len(frame) < offset + _GOOSE_HEADER_SIZE or frame[6:12] != source_mac:
        return False
    if int.from_bytes(frame[12:14], "big") == _VLAN_ETHERTYPE:
        offset += 4
    if len(frame) < offset + _GOOSE_HEADER_SIZE:
        return False
    if int.from_bytes(frame[offset - 2:offset], "big") != ethertype:
        return False

    goose = frame[offset:]
    if int.from_bytes(goose[2:4], "big") != len(goose):
        return False
    return _valid_apdu(goose[_GOOSE_HEADER_SIZE:])
