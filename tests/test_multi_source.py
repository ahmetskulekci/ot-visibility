import importlib.util
from ipaddress import ip_address
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from ot_visibility.__main__ import compare


ROOT = Path(__file__).resolve().parents[1]
RELAY = "192.0.2.50"
PEER = "192.0.2.62"
MAC = bytes.fromhex("020000000001")


@unittest.skipUnless(importlib.util.find_spec("yaml"), "install the compose extra")
@unittest.skipUnless(importlib.util.find_spec("dpkt"), "install the pcap extra")
class MultiSourceTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.compose = self.directory / "private-compose.yaml"
        self.compose.write_text(f"""\
services:
  relay:
    networks:
      station: {{ipv4_address: {RELAY}}}
networks:
  station: {{}}
""", encoding="utf-8")

    def atomics(self, key):
        path = self.directory / f"private-assets-{key}.json"
        path.write_text(json.dumps([{
            "ip": RELAY, "hostname": f"relay-{key}", "ports": [{"port": 102, "service": "mms"}],
        }]), encoding="utf-8")
        return path

    def zeek(self, key, timestamp):
        path = self.directory / f"private-zeek-{key}.log"
        path.write_text(json.dumps({
            "uid": "fixture-uid", "ts": timestamp, "proto": "tcp", "service": "mms",
            "id.orig_h": RELAY, "id.orig_p": 32000, "id.resp_h": PEER, "id.resp_p": 102,
        }) + "\n", encoding="utf-8")
        return path

    def pcap(self, key, *packets):
        import dpkt

        path = self.directory / f"private-pcap-{key}.pcap"
        with path.open("wb") as stream:
            writer = dpkt.pcap.Writer(stream)
            for timestamp, packet in packets:
                writer.writepkt(bytes(packet), ts=timestamp)
        return path

    def tcp_frame(self):
        import dpkt

        tcp = dpkt.tcp.TCP(sport=32000, dport=102)
        ip = dpkt.ip.IP(src=ip_address(RELAY).packed, dst=ip_address(PEER).packed,
                        p=dpkt.ip.IP_PROTO_TCP, data=tcp)
        ip.len = len(ip)
        return dpkt.ethernet.Ethernet(src=MAC, dst=b"\xff" * 6, type=0x0800, data=ip)

    def run_compare(self, *inputs, capture_id=None):
        args = ["--compose", str(self.compose), "--segment", "station"]
        for source, path in inputs:
            args.extend((f"--{source}", str(path)))
        if capture_id is not None:
            args.extend(("--capture-id", capture_id))
        return subprocess.run(
            [sys.executable, "-B", "-m", "ot_visibility", "compare", *args],
            cwd=ROOT,
            capture_output=True,
        )

    def report(self, result):
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertNotIn(str(self.directory).encode(), result.stdout)
        self.assertNotIn(b"private-", result.stdout)
        return json.loads(result.stdout)

    def test_repeated_types_keep_individual_evidence_and_stable_flow_scopes(self):
        frame = self.tcp_frame()
        atomics = (self.atomics("a"), self.atomics("z"))
        pcaps = (self.pcap("a", (1, frame)), self.pcap("z", (2, frame)))
        zeek = (self.zeek("a", 3), self.zeek("z", 4))
        inputs = (
            ("zeek", zeek[1]), ("atomics", atomics[1]), ("pcap", pcaps[0]),
            ("atomics", atomics[0]), ("pcap", pcaps[1]), ("zeek", zeek[0]),
        )
        result = self.run_compare(*inputs)
        report = self.report(result)
        reversed_result = self.run_compare(*reversed(inputs))
        self.report(reversed_result)
        self.assertEqual(reversed_result.stdout, result.stdout)
        self.assertEqual(compare(self.compose, atomics, "station", list(pcaps), zeek), report)

        relay, = report["devices"]
        inventory = [row for row in relay["observed_traffic"] if row["source"] == "atomics"]
        self.assertEqual([row["reference"] for row in inventory], [
            "file[1].asset[0]", "file[1].asset[0].ports[0]",
            "file[2].asset[0]", "file[2].asset[0].ports[0]",
        ])
        self.assertEqual([row["hostname"] for row in inventory if row["kind"] == "asset"],
                         ["relay-a", "relay-z"])
        self.assertTrue(all("capture_id" not in row for row in inventory))

        flows = relay["observed_flows"]
        self.assertEqual([(row["capture_id"], row["first_seen"], row["last_seen"]) for row in flows], [
            ("pcap-1", 1, 1), ("pcap-2", 2, 2), ("zeek-1", 3, 3), ("zeek-2", 4, 4),
        ])
        for flow in flows:
            source = flow["capture_id"].split("-")[0]
            reference = "packet[1].flow.src" if source == "pcap" else "conn[1].orig"
            self.assertEqual(flow["evidence"], [{
                "source": source, "reference": reference, "capture_id": flow["capture_id"],
            }])

    def test_aliases_and_exact_repeats_keep_single_file_output(self):
        paths = (self.atomics("a"), self.pcap("a", (1, self.tcp_frame())), self.zeek("a", 2))
        singleton_inputs = list(zip(("atomics", "pcap", "zeek"), paths))
        duplicate_inputs = []
        for source, path in singleton_inputs:
            alias = self.directory / f"private-alias-{source}"
            alias.symlink_to(path.name)
            hardlink = self.directory / f"private-hardlink-{source}"
            hardlink.hardlink_to(path)
            duplicate_inputs.extend(((source, alias), (source, hardlink), (source, path), (source, path)))

        for capture_id in (None, "station-session"):
            with self.subTest(capture_id=capture_id):
                single = self.run_compare(*singleton_inputs, capture_id=capture_id)
                repeated = self.run_compare(*duplicate_inputs, capture_id=capture_id)
                report = self.report(single)
                self.report(repeated)
                self.assertEqual(repeated.stdout, single.stdout)
                self.assertEqual(compare(self.compose, paths[0], "station", *paths[1:], capture_id), report)
                relay, = report["devices"]
                self.assertEqual(relay["observed_traffic"][0]["reference"], "asset[0]")
                self.assertEqual(len(relay["observed_flows"]), 2 if capture_id is None else 1)

    def test_caller_capture_id_applies_only_to_single_pcap_and_zeek(self):
        inputs = (
            ("atomics", self.atomics("a")), ("atomics", self.atomics("z")),
            ("pcap", self.pcap("a", (1, self.tcp_frame()))), ("zeek", self.zeek("a", 2)),
        )
        report = self.report(self.run_compare(*inputs, capture_id="station-session"))
        relay, = report["devices"]
        flow, = relay["observed_flows"]
        self.assertEqual(flow["capture_id"], "station-session")
        self.assertEqual(flow["sources"], ["pcap", "zeek"])
        self.assertEqual([row.get("capture_id") for row in relay["observed_traffic"]],
                         [None, None, None, None, "station-session", "station-session"])

    def test_caller_capture_id_is_ambiguous_with_distinct_capture_files(self):
        for source, paths in (
            ("pcap", (self.pcap("a"), self.pcap("z"))),
            ("zeek", (self.zeek("a", 1), self.zeek("z", 2))),
        ):
            with self.subTest(source=source):
                result = self.run_compare(*((source, path) for path in paths), capture_id="shared")
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"--capture-id is ambiguous", result.stderr)
                self.assertEqual(result.stdout, b"")

    def test_single_log_is_not_paired_with_either_of_two_pcaps(self):
        frame = self.tcp_frame()
        report = self.report(self.run_compare(
            ("pcap", self.pcap("a", (1, frame))), ("pcap", self.pcap("z", (2, frame))),
            ("zeek", self.zeek("a", 1)),
        ))
        relay, = report["devices"]
        self.assertEqual([(flow.get("capture_id"), flow["sources"]) for flow in relay["observed_flows"]], [
            (None, ["zeek"]), ("pcap-1", ["pcap"]), ("pcap-2", ["pcap"]),
        ])

    def test_arp_attributes_frames_only_in_its_own_pcap(self):
        import dpkt

        frame = dpkt.ethernet.Ethernet(src=MAC, dst=b"\xff" * 6, type=0x88B8, data=bytes(8))
        arp = dpkt.arp.ARP(op=1, sha=MAC, spa=ip_address(RELAY).packed,
                           tha=bytes(6), tpa=ip_address(PEER).packed)
        request = dpkt.ethernet.Ethernet(src=MAC, dst=b"\xff" * 6, type=0x0806, data=arp)
        first = self.pcap("a", (1, frame), (2, request))
        second = self.pcap("z", (1, frame))
        report = self.report(self.run_compare(("pcap", second), ("pcap", first)))

        relay, = report["devices"]
        matched, = [row for row in relay["observed_traffic"] if row["kind"] == "ethernet"]
        unmatched, = report["unmatched_observations"]
        self.assertEqual(matched["reference"], unmatched["reference"])
        self.assertEqual(matched["capture_id"], "pcap-1")
        self.assertEqual(matched["attribution"], "same_capture_arp")
        self.assertEqual(unmatched["capture_id"], "pcap-2")
        self.assertNotIn("attribution", unmatched)

    def test_input_error_uses_stable_label_without_path(self):
        invalid = self.directory / "private-invalid.json"
        invalid.write_text("{}", encoding="utf-8")
        result = self.run_compare(("atomics", invalid), ("atomics", self.atomics("a")))
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"atomics-2: expected a top-level JSON array", result.stderr)
        self.assertNotIn(b"private-", result.stderr)
        self.assertEqual(result.stdout, b"")
