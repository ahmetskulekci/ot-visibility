import io
import json
import struct
import unittest
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory

from ot_visibility.analysis import InputError
from ot_visibility.goose import verifies_goose

try:
    import dpkt
except ModuleNotFoundError as error:
    if error.name != "dpkt":
        raise
    dpkt = None
else:
    from ot_visibility.pcap import load_pcap


_SOURCE = bytes.fromhex("020000000001")
_DESTINATION = bytes.fromhex("020000000002")
_IPV4 = ("192.0.2.1", "198.51.100.2")
_IPV6 = ("2001:db8::1", "2001:db8::2")
_GOOSE_BODY = bytes.fromhex("800141810101820142840800000000000000008501018601008701008801018901008a0100ab00")


def _ethernet(ethertype, data):
    return _DESTINATION + _SOURCE + struct.pack(">H", ethertype) + bytes(data)


def _goose():
    apdu = bytes((0x61, len(_GOOSE_BODY))) + _GOOSE_BODY
    return _ethernet(0x88B8, struct.pack(">HHI", 1, 8 + len(apdu), 0) + apdu)


def _arp():
    return _ethernet(0x0806, dpkt.arp.ARP(
        sha=_SOURCE, spa=ip_address(_IPV4[0]).packed, tpa=ip_address(_IPV4[1]).packed,
    ))


def _flow(addresses, protocol, reverse=False):
    ports = (49152, 15000)
    if reverse:
        addresses = addresses[::-1]
        ports = ports[::-1]
    source, destination = (ip_address(address) for address in addresses)
    if protocol == 6:
        transport = dpkt.tcp.TCP(sport=ports[0], dport=ports[1])
    else:
        transport = dpkt.udp.UDP(sport=ports[0], dport=ports[1])
    if source.version == 4:
        ip = dpkt.ip.IP(src=source.packed, dst=destination.packed, p=protocol, data=transport)
        return _ethernet(0x0800, ip)
    ip = dpkt.ip6.IP6(src=source.packed, dst=destination.packed, nxt=protocol,
                     plen=len(transport), data=transport)
    return _ethernet(0x86DD, ip)


def _capture(writer, frames, **kwargs):
    stream = io.BytesIO()
    capture = writer(stream, **kwargs)
    for index, frame in enumerate(frames, start=1):
        capture.writepkt(frame, ts=index + 0.25)
    return stream.getvalue()


def _ng_block(byte_order, kind, data):
    size = 12 + len(data)
    return struct.pack(byte_order + "II", kind, size) + data + struct.pack(byte_order + "I", size)


def _padded(frame):
    return frame + b"\0" * (-len(frame) % 4)


@unittest.skipUnless(dpkt is not None, "install the pcap extra")
class PcapTest(unittest.TestCase):
    def _load(self, capture):
        with TemporaryDirectory(dir=Path.cwd()) as directory:
            path = Path(directory, "capture.bin")
            path.write_bytes(capture)
            return load_pcap(path, "ot-test")

    def test_both_formats_preserve_order_direction_and_first_timestamp(self):
        goose = _goose()
        frames = [
            b"", _arp(), _flow(_IPV4, 6), _flow(_IPV4, 6), _flow(_IPV4, 6, reverse=True),
            _flow(_IPV6, 17), goose, _ethernet(0x88CC, b""),
            _flow(_IPV4, 17), _flow(_IPV6, 6),
        ]
        for writer in (dpkt.pcap.Writer, dpkt.pcapng.Writer):
            with self.subTest(format=writer.__module__):
                observations = self._load(_capture(writer, frames))
                base = {"source": "pcap", "segment": "ot-test"}
                self.assertEqual(observations[0], dict(base, kind="arp", reference="packet[2].arp",
                                                       ip=_IPV4[0], mac=_SOURCE.hex(":")))
                self.assertEqual(observations[5], dict(base, kind="ethernet", reference="packet[7].ethernet",
                                                       ethertype=0x88B8, mac=_SOURCE.hex(":"),
                                                       frame_hex=goose.hex()))
                self.assertTrue(verifies_goose(observations[5]["frame_hex"], _SOURCE, 0x88B8))
                flows = [row for row in observations if row["kind"] == "flow"]
                self.assertEqual(len(flows), 8)
                for index, (number, protocol, addresses) in enumerate((
                    (3, "tcp", _IPV4), (6, "udp", _IPV6), (9, "udp", _IPV4), (10, "tcp", _IPV6),
                )):
                    common = dict(base, kind="flow", transport=protocol, timestamp=number + 0.25)
                    self.assertEqual(flows[2 * index], dict(
                        common, reference=f"packet[{number}].flow.src", ip=addresses[0],
                        peer_ip=addresses[1], local_port=49152, peer_port=15000,
                    ))
                    self.assertEqual(flows[2 * index + 1], dict(
                        common, reference=f"packet[{number}].flow.dst", ip=addresses[1],
                        peer_ip=addresses[0], local_port=15000, peer_port=49152,
                    ))
                self.assertEqual(len({row["reference"] for row in observations}), len(observations))
                json.dumps(observations, allow_nan=False)

    def test_malformed_packets_and_vlan_goose(self):
        tcp = _flow(_IPV4, 6)
        udp = _flow(_IPV6, 17)
        wrong_version = tcp[:14] + b"\x65" + tcp[15:]
        long_tcp_header = tcp[:46] + b"\xf0" + tcp[47:]
        long_udp_datagram = udp[:58] + b"\x00\xff" + udp[60:]
        invalid_arp = _arp()[:18] + b"\x05" + _arp()[19:]
        goose = _goose()
        vlan = goose[:12] + b"\x81\x00\x00\x07" + goose[12:]
        observations = self._load(_capture(dpkt.pcap.Writer, [
            tcp[:-1], wrong_version, long_tcp_header, udp[:-1], long_udp_datagram,
            invalid_arp, goose[:14], vlan, tcp,
        ]))
        self.assertEqual([row["reference"] for row in observations], [
            "packet[8].ethernet", "packet[9].flow.src", "packet[9].flow.dst",
        ])
        self.assertEqual(observations[0]["frame_hex"], vlan.hex())
        self.assertTrue(verifies_goose(observations[0]["frame_hex"], _SOURCE, 0x88B8))

    def test_classic_big_endian_nanoseconds(self):
        frame = _flow(_IPV4, 6)
        header = bytes(dpkt.pcap.FileHdr(magic=dpkt.pcap.TCPDUMP_MAGIC_NANO))
        record = bytes(dpkt.pcap.PktHdr(tv_sec=1, tv_usec=125, caplen=len(frame), len=len(frame)))
        observations = self._load(header + record + frame)
        self.assertEqual(observations[0]["timestamp"], 1.000000125)

    def test_ipv6_extension_header_and_non_initial_fragment(self):
        frame = _flow(_IPV6, 17)
        prefix = frame[:18] + struct.pack(">H", len(frame) - 54 + 8)
        fragment_header = struct.pack(">BBHI", 17, 0, 8, 1)
        fragment = prefix + bytes([44]) + frame[21:54] + fragment_header + frame[54:]
        destination_options = prefix + bytes([60]) + frame[21:54] + b"\x11" + b"\0" * 7 + frame[54:]
        observations = self._load(_capture(dpkt.pcap.Writer, [fragment, destination_options]))
        self.assertEqual([row["reference"] for row in observations], [
            "packet[2].flow.src", "packet[2].flow.dst",
        ])

    def test_pcapng_per_interface_resolution_and_no_timestamp(self):
        little = "<"
        big = ">"
        epb, spb = dpkt.pcapng.PCAPNG_BT_EPB, dpkt.pcapng.PCAPNG_BT_SPB
        pb = dpkt.pcapng.PCAPNG_BT_PB
        frame = _flow(_IPV4, 17)
        second_frame = _flow(_IPV6, 17)
        resolution = struct.pack("<HHB3x", dpkt.pcapng.PCAPNG_OPT_IF_TSRESOL, 1, 0x8A)
        offset = struct.pack("<HHq", dpkt.pcapng.PCAPNG_OPT_IF_TSOFFSET, 8, -2)
        idb = _ng_block(little, dpkt.pcapng.PCAPNG_BT_IDB,
                        struct.pack("<HHI", 1, 0, 1500) + resolution + offset)
        packets = (
            bytes(dpkt.pcapng.InterfaceDescriptionBlockLE()) + idb
            + _ng_block(little, epb, struct.pack("<IIIII", 1, 0, 2304, len(frame), len(frame)) + _padded(frame))
            + _ng_block(little, 0xFF, b"")
        )
        capture = bytes(dpkt.pcapng.SectionHeaderBlockLE(sec_len=len(packets))) + packets
        capture += bytes(dpkt.pcapng.SectionHeaderBlock()) + bytes(dpkt.pcapng.InterfaceDescriptionBlock())
        capture += _ng_block(big, spb, struct.pack(">I", len(second_frame)) + _padded(second_frame))
        third_frame = _flow(_IPV4, 6)
        capture += _ng_block(big, pb, struct.pack(">HHIIII", 0, 0, 0, 125000, len(third_frame), len(third_frame))
                             + _padded(third_frame))

        first_src, first_dst, second_src, second_dst, third_src, third_dst = self._load(capture)
        self.assertEqual(first_src["timestamp"], 0.25)
        self.assertEqual(first_dst["timestamp"], 0.25)
        self.assertEqual(second_src["reference"], "packet[2].flow.src")
        self.assertNotIn("timestamp", second_src)
        self.assertNotIn("timestamp", second_dst)
        self.assertEqual(third_src["reference"], "packet[3].flow.src")
        self.assertEqual(third_dst["timestamp"], 0.125)

    def test_snaplen_truncated_goose_never_supplies_a_frame(self):
        goose = _goose()
        # The captured bytes end at the end of the APDU, before the original frame ends.
        classic = bytes(dpkt.pcap.FileHdr()) + bytes(dpkt.pcap.PktHdr(caplen=len(goose), len=len(goose) + 4))
        pcapng = bytes(dpkt.pcapng.SectionHeaderBlock()) + bytes(dpkt.pcapng.InterfaceDescriptionBlock())
        epb = struct.pack(">IIIII", 0, 0, 0, len(goose), len(goose) + 4) + _padded(goose)
        for capture in (classic + goose, pcapng + _ng_block(">", dpkt.pcapng.PCAPNG_BT_EPB, epb)):
            self.assertEqual(self._load(capture), [])

    def test_capture_structure_and_linktype_errors(self):
        classic = _capture(dpkt.pcap.Writer, [_goose()])
        pcapng = _capture(dpkt.pcapng.Writer, [_goose()])
        section = bytes(dpkt.pcapng.SectionHeaderBlock())
        interface = bytes(dpkt.pcapng.InterfaceDescriptionBlock())
        bad_interface = bytes(dpkt.pcapng.InterfaceDescriptionBlock(linktype=dpkt.pcap.DLT_LINUX_SLL))
        bad_packet = struct.pack(">IIIII", 1, 0, 0, 0, 0)
        bad_length = struct.pack(">IIIII", 0, 0, 0, 16, 16)
        for name, capture in {
            "unknown magic": b"invalid format",
            "truncated PCAP header": classic[:10],
            "truncated PCAP record header": classic[:25],
            "truncated PCAP record frame": classic[:-1],
            "non-Ethernet PCAP": _capture(dpkt.pcap.Writer, [], linktype=dpkt.pcap.DLT_LINUX_SLL),
            "truncated PCAPNG block": pcapng[:-1],
            "incorrect PCAPNG block trailer": pcapng[:-4] + b"\0" * 4,
            "trailing PCAPNG fragment": pcapng + b"\0",
            "missing PCAPNG interface": section,
            "non-Ethernet PCAPNG": section + bad_interface,
            "mixed PCAPNG link types": section + interface + bad_interface,
            "undeclared PCAPNG interface": section + interface + _ng_block(">", 6, bad_packet),
            "PCAPNG data overruns block": section + interface + _ng_block(">", 6, bad_length),
        }.items():
            with self.subTest(case=name), self.assertRaises(InputError):
                self._load(capture)
