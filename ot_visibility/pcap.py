"""Read Ethernet observations from saved PCAP and PCAPNG captures."""

import struct
from ipaddress import ip_address
from pathlib import Path

import dpkt
from dpkt import pcap, pcapng

from .analysis import InputError
from .goose import _GOOSE_ETHERTYPE


_SECTION_MAGIC = pcapng.PCAPNG_BT_SHB.to_bytes(4, "big")
_SECTION_BYTE_ORDER = {b"\x1a\x2b\x3c\x4d": ">", b"\x4d\x3c\x2b\x1a": "<"}
_OBSERVED_TYPES = {
    dpkt.ethernet.ETH_TYPE_8021Q, dpkt.ethernet.ETH_TYPE_8021AD,
    dpkt.ethernet.ETH_TYPE_QINQ1, dpkt.ethernet.ETH_TYPE_QINQ2,
    _GOOSE_ETHERTYPE, dpkt.ethernet.ETH_TYPE_ARP,
    dpkt.ethernet.ETH_TYPE_IP, dpkt.ethernet.ETH_TYPE_IP6,
}


def _read_exact(stream, size, end):
    if size < 0 or size > end - stream.tell():
        raise ValueError("truncated capture header or record")
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("truncated capture header or record")
    return data


def _ethernet_only(linktype):
    if linktype != pcap.DLT_EN10MB:
        raise ValueError("capture link type must be Ethernet")


def _classic_packets(stream, end, magic):
    header_type = pcap.MAGIC_TO_PKT_HDR[magic]
    little_endian = header_type in (pcap.LEPktHdr, pcap.LEPktModHdr)
    file_header_type = pcap.LEFileHdr if little_endian else pcap.FileHdr
    header = file_header_type(_read_exact(stream, file_header_type.__hdr_len__, end))
    if (header.v_major, header.v_minor) != (pcap.PCAP_VERSION_MAJOR, pcap.PCAP_VERSION_MINOR):
        raise ValueError("unsupported PCAP version")
    # The upper bits can carry link-layer metadata such as the FCS length.
    _ethernet_only(header.linktype & 0xFFFF)
    precision = 10**9 if magic in (pcap.TCPDUMP_MAGIC_NANO, pcap.PMUDPCT_MAGIC_NANO) else 10**6
    while stream.tell() < end:
        packet = header_type(_read_exact(stream, header_type.__hdr_len__, end))
        if packet.caplen > min(header.snaplen, packet.len) or packet.tv_usec >= precision:
            raise ValueError("invalid PCAP packet length or timestamp")
        frame = _read_exact(stream, packet.caplen, end)
        yield packet.tv_sec + packet.tv_usec / precision, frame, packet.caplen == packet.len


def _ng_block(stream, end, byte_order):
    prefix = _read_exact(stream, 8, end)
    section_header = prefix[:4] == _SECTION_MAGIC
    if section_header:
        prefix += _read_exact(stream, 4, end)
        byte_order = _SECTION_BYTE_ORDER.get(prefix[8:12])
        if byte_order is None:
            raise ValueError("invalid PCAPNG byte-order magic")
    elif byte_order is None:
        raise ValueError("missing PCAPNG section header")
    block_type, size = struct.unpack_from(byte_order + "II", prefix)
    minimum = pcapng.SectionHeaderBlock.__hdr_len__ if section_header else 12
    if size < minimum or size % 4:
        raise ValueError("invalid PCAPNG block size")
    block = prefix + _read_exact(stream, size - len(prefix), end)
    if struct.unpack_from(byte_order + "I", block, size - 4)[0] != size:
        raise ValueError("inconsistent PCAPNG block lengths")
    return block_type, block, byte_order


def _ng_options(block, offset, byte_order):
    end = len(block) - 4
    if offset > end:
        raise ValueError("PCAPNG fields exceed block size")
    while offset < end:
        code, size = struct.unpack_from(byte_order + "HH", block, offset)
        start = offset + 4
        offset = start + ((size + 3) & ~3)
        if offset > end:
            raise ValueError("truncated PCAPNG option")
        if code == pcapng.PCAPNG_OPT_ENDOFOPT:
            if size or offset != end:
                raise ValueError("invalid PCAPNG end-of-options marker")
            break
        yield code, block[start:start + size]


def _ng_interface(block, byte_order):
    linktype, _, snaplen = struct.unpack_from(byte_order + "HHI", block, 8)
    _ethernet_only(linktype)
    divisor, offset = 10**6, 0
    for code, data in _ng_options(block, 16, byte_order):
        if code == pcapng.PCAPNG_OPT_IF_TSRESOL:
            resolution, = struct.unpack("B", data)
            base = 2 if resolution & 0x80 else 10
            divisor = base ** (resolution & 0x7F)
        elif code == pcapng.PCAPNG_OPT_IF_TSOFFSET:
            offset, = struct.unpack(byte_order + "q", data)
    return snaplen, divisor, offset


def _ng_packet(block_type, block, byte_order, interfaces):
    if block_type == pcapng.PCAPNG_BT_SPB:
        original, = struct.unpack_from(byte_order + "I", block, 8)
        interface, data_start = 0, 12
    else:
        interface_format = "I" if block_type == pcapng.PCAPNG_BT_EPB else "H2x"
        interface, high, low, captured, original = struct.unpack_from(
            byte_order + interface_format + "IIII", block, 8
        )
        data_start = 28
    if interface >= len(interfaces):
        raise ValueError("unknown PCAPNG packet interface")
    snaplen, divisor, offset = interfaces[interface]
    limit = min(original, snaplen) if snaplen else original
    if block_type == pcapng.PCAPNG_BT_SPB:
        captured, timestamp = limit, None
    else:
        timestamp = offset + ((high << 32) | low) / divisor
    options_start = data_start + ((captured + 3) & ~3)
    if captured > limit or options_start > len(block) - 4:
        raise ValueError("invalid PCAPNG packet length")
    if block_type == pcapng.PCAPNG_BT_SPB:
        if options_start != len(block) - 4:
            raise ValueError("invalid PCAPNG simple packet size")
    else:
        for _ in _ng_options(block, options_start, byte_order):
            pass
    return timestamp, block[data_start:data_start + captured], captured == original


def _ng_packets(stream, end):
    byte_order = None
    interfaces = []
    found_interface = False
    section_end = None
    while stream.tell() < end:
        start = stream.tell()
        block_type, block, byte_order = _ng_block(stream, end, byte_order)
        if block_type == pcapng.PCAPNG_BT_SHB:
            if section_end is not None and start != section_end:
                raise ValueError("inconsistent PCAPNG section length")
            major, _, section_size = struct.unpack_from(byte_order + "HHq", block, 12)
            for _ in _ng_options(block, 24, byte_order):
                pass
            if major != pcapng.PCAPNG_VERSION_MAJOR:
                raise ValueError("unsupported PCAPNG version")
            if section_size < -1 or section_size > end - stream.tell():
                raise ValueError("invalid PCAPNG section length")
            section_end = None if section_size == -1 else stream.tell() + section_size
            interfaces = []
            continue
        if section_end is not None and stream.tell() > section_end:
            raise ValueError("PCAPNG block exceeds section length")
        if block_type == pcapng.PCAPNG_BT_IDB:
            interfaces.append(_ng_interface(block, byte_order))
            found_interface = True
        elif block_type in (pcapng.PCAPNG_BT_EPB, pcapng.PCAPNG_BT_PB, pcapng.PCAPNG_BT_SPB):
            yield _ng_packet(block_type, block, byte_order, interfaces)
    if not found_interface:
        raise ValueError("missing PCAPNG interface description")


def _transport(ip, available):
    if isinstance(ip, dpkt.ip.IP):
        header_size = ip.hl * 4
        if ip.v != 4 or not header_size <= ip.len <= available or ip.mf or ip.offset:
            return None
        transport_size = ip.len - header_size
    elif isinstance(ip, dpkt.ip6.IP6):
        if ip.v != 6 or not 0 < ip.plen <= available - ip.__hdr_len__:
            return None
        if any(isinstance(header, dpkt.ip6.IP6FragmentHeader) and (header.frag_off or header.m_flag)
               for header in ip.all_extension_headers):
            return None
        transport_size = ip.plen - sum(header.length for header in ip.all_extension_headers)
    else:
        return None

    transport = ip.data
    if isinstance(transport, dpkt.tcp.TCP) and transport.off * 4 <= transport_size:
        return "tcp"
    if isinstance(transport, dpkt.udp.UDP) and transport.__hdr_len__ <= transport.ulen == transport_size:
        return "udp"
    return None


def _frame_observations(frame, full_frame, timestamp, number, segment, seen_flows):
    outer_type = int.from_bytes(frame[12:14], "big")
    if outer_type not in _OBSERVED_TYPES:
        return
    try:
        ethernet = dpkt.ethernet.Ethernet(frame)
    except (dpkt.UnpackError, struct.error, IndexError, RecursionError):
        return

    tags = getattr(ethernet, "vlan_tags", ())
    ethertype = tags[-1].type if tags else ethernet.type
    available = len(frame) - ethernet.__hdr_len__ - sum(len(tag) for tag in tags)
    base = {"source": "pcap", "segment": segment}
    reference = f"packet[{number}]"
    payload = ethernet.data
    if ethertype == _GOOSE_ETHERTYPE:
        if full_frame and available >= 8:
            yield dict(base, kind="ethernet", reference=f"{reference}.ethernet",
                       ethertype=ethertype, mac=ethernet.src.hex(":"), frame_hex=frame.hex())
    elif ethertype == dpkt.ethernet.ETH_TYPE_ARP and isinstance(payload, dpkt.arp.ARP):
        if ((payload.hrd, payload.pro, payload.hln, payload.pln)
                == (dpkt.arp.ARP_HRD_ETH, dpkt.arp.ARP_PRO_IP, 6, 4)
                and payload.op in (dpkt.arp.ARP_OP_REQUEST, dpkt.arp.ARP_OP_REPLY)):
            yield dict(base, kind="arp", reference=f"{reference}.arp",
                       ip=str(ip_address(payload.spa)), mac=payload.sha.hex(":"))
    elif ethertype in (dpkt.ethernet.ETH_TYPE_IP, dpkt.ethernet.ETH_TYPE_IP6):
        transport = _transport(payload, available)
        if transport is None:
            return
        src, dst = str(ip_address(payload.src)), str(ip_address(payload.dst))
        sport, dport = payload.data.sport, payload.data.dport
        for direction, ip, peer_ip, local_port, peer_port in (
            ("src", src, dst, sport, dport), ("dst", dst, src, dport, sport),
        ):
            key = (ip, peer_ip, local_port, peer_port, transport)
            if key in seen_flows:
                continue
            seen_flows.add(key)
            observation = dict(base, kind="flow", reference=f"{reference}.flow.{direction}",
                               ip=ip, peer_ip=peer_ip, local_port=local_port,
                               peer_port=peer_port, transport=transport)
            if timestamp is not None:
                observation["timestamp"] = timestamp
            yield observation


def load_pcap(path: Path, segment: str) -> list[dict]:
    """Load passive observations, numbering all packet records from one."""
    if not isinstance(segment, str) or not segment.strip():
        raise InputError("segment must be a nonempty string")
    observations = []
    seen_flows = set()
    try:
        with path.open("rb") as stream:
            end = stream.seek(0, 2)
            stream.seek(0)
            signature = stream.read(4)
            stream.seek(0)
            magic = int.from_bytes(signature, "big")
            if signature == _SECTION_MAGIC:
                packets = _ng_packets(stream, end)
            elif magic in pcap.MAGIC_TO_PKT_HDR:
                packets = _classic_packets(stream, end, magic)
            else:
                raise ValueError("expected PCAP or PCAPNG magic")
            for number, (timestamp, frame, full_frame) in enumerate(packets, start=1):
                observations.extend(_frame_observations(
                    frame, full_frame, timestamp, number, segment, seen_flows
                ))
    except OSError:
        raise InputError(f"{path}: could not read capture") from None
    except (ValueError, dpkt.UnpackError, struct.error) as error:
        detail = str(error) if isinstance(error, ValueError) else "truncated or invalid capture structure"
        raise InputError(f"{path}: {detail}") from None
    return observations
