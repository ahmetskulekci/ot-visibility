"""Read-only recognition of Ethernet GOOSE frames."""

from binascii import unhexlify


_GOOSE_ETHERTYPE = 0x88B8
_ETHERNET_HEADER_SIZE = 14
_VLAN_ETHERTYPE = 0x8100
_GOOSE_HEADER_SIZE = 8
_MANDATORY_TAGS = (0x80, 0x81, 0x82, *range(0x84, 0x8B), 0xAB)


def _tlv(data, offset, limit=None):
    """Read a BER identifier and its minimal definite-length value span."""
    if limit is None:
        limit = len(data)
    if offset >= limit:
        raise ValueError("missing BER identifier")
    tag = data[offset]
    offset += 1
    if tag in (0x00, 0x20):
        raise ValueError("reserved BER identifier")
    if tag & 0x1F == 0x1F:
        if offset >= limit or data[offset] & 0x7F == 0:
            raise ValueError("invalid BER high-tag number")
        if data[offset] < 0x1F:
            raise ValueError("nonminimal BER high-tag number")
        while offset < limit and data[offset] & 0x80:
            offset += 1
        if offset >= limit:
            raise ValueError("incomplete BER high-tag number")
        offset += 1

    if offset >= limit:
        raise ValueError("missing BER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise ValueError("indefinite BER length")
    elif first == 0xFF:
        raise ValueError("reserved BER length")
    elif first == 0x81:
        if offset >= limit:
            raise ValueError("truncated BER length")
        length = data[offset]
        if length < 0x80:
            raise ValueError("nonminimal BER length")
        offset += 1
    elif first == 0x82:
        if offset + 2 > limit:
            raise ValueError("truncated BER length")
        if data[offset] == 0:
            raise ValueError("nonminimal BER length")
        length = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2
    else:
        raise ValueError("unsupported BER length")

    end = offset + length
    if end > limit:
        raise ValueError("truncated BER value")
    return tag, offset, end


def _element_count(data, start, end):
    count = 0
    offset = start
    stack = []
    while offset < end:
        tag, value_start, offset = _tlv(data, offset, end)
        if tag & 0x20:
            stack.append((value_start, offset))
        count += 1
    while stack:
        nested_offset, nested_limit = stack.pop()
        while nested_offset < nested_limit:
            tag, value_start, nested_offset = _tlv(data, nested_offset, nested_limit)
            if tag & 0x20:
                stack.append((value_start, nested_offset))
    return count


def _valid_apdu(apdu):
    try:
        tag, body_start, end = _tlv(apdu, 0, len(apdu))
        if tag != 0x61 or end != len(apdu):
            return False

        fields = {}
        offset = body_start
        while offset < end:
            tag, value_start, offset = _tlv(apdu, offset, end)
            if tag in fields:
                return False
            fields[tag] = (value_start, offset)

        expected_tags = _MANDATORY_TAGS
        if 0x83 in fields:
            expected_tags = (*expected_tags[:3], 0x83, *expected_tags[3:])
        if tuple(fields) != expected_tags:
            return False

        if (
            fields[0x80][0] == fields[0x80][1]
            or fields[0x82][0] == fields[0x82][1]
            or fields[0x84][1] - fields[0x84][0] != 8
        ):
            return False
        if any(fields[tag][1] - fields[tag][0] != 1 for tag in (0x87, 0x89)):
            return False
        for tag in (0x81, 0x85, 0x86, 0x88, 0x8A):
            start, stop = fields[tag]
            if start == stop or apdu[start] & 0x80:
                return False

        all_data_start, all_data_end = fields[0xAB]
        num_entries_start, num_entries_end = fields[0x8A]
        return _element_count(apdu, all_data_start, all_data_end) == int.from_bytes(
            apdu[num_entries_start:num_entries_end], "big"
        )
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
