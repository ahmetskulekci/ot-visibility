import importlib.util
import json
from ipaddress import ip_address
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = """\
services:
  relay:
    x-ot-visibility:
      role: Protection relay
      protocols: [MMS, GOOSE]
    environment:
      DEMO_VALUE: fixture-value-stays-in-compose
    networks:
      station: {ipv4_address: 192.0.2.50}
  breaker:
    networks:
      station: {ipv4_address: 192.0.2.62}
  other-relay:
    networks:
      isolated: {ipv4_address: 192.0.2.50}
  dynamic:
    networks: [station]
networks:
  station: {}
  isolated: {}
"""
EXPORT = [
    {
        "ip": "192.0.2.50",
        "mac": "",
        "ports": [{"port": 102, "service": "S7comm / ISO-TSAP"}],
        "sources": ["AutoFP"],
        "services_protocols": ["S7comm / ISO-TSAP"],
    },
    {"ip": "192.0.2.99", "ports": []},
]


@unittest.skipUnless(importlib.util.find_spec("yaml"), "install the compose extra")
class CompareTests(unittest.TestCase):
    def run_compare(self, segment):
        with TemporaryDirectory() as directory:
            compose = Path(directory) / "compose.yaml"
            export = Path(directory) / "assets.json"
            compose.write_text(COMPOSE, encoding="utf-8")
            export.write_text(json.dumps(EXPORT), encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-B", "-m", "ot_visibility", "compare",
                 "--compose", str(compose), "--atomics", str(export), "--segment", segment],
                cwd=ROOT,
                capture_output=True,
            )

    def test_reports_observations_and_segment_coverage_without_verifying_port(self):
        result = self.run_compare("station")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertNotIn(b"fixture-value-stays-in-compose", result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["export_segment"], "station")
        devices = {row["id"]: row for row in report["devices"]}
        self.assertEqual(devices["relay"]["expected_role"], "Protection relay")
        self.assertEqual(devices["relay"]["declared_protocols"], ["MMS", "GOOSE"])
        self.assertEqual(devices["relay"]["visibility"], "observed")
        self.assertEqual(devices["relay"]["verified_protocols"], [])
        self.assertEqual({row["kind"] for row in devices["relay"]["observed_traffic"]}, {"asset", "port"})
        self.assertEqual(devices["breaker"]["visibility"], "not_in_export")
        self.assertEqual(devices["breaker"]["topology_addresses"], {"ip": "192.0.2.62"})
        self.assertEqual(devices["other-relay"]["visibility"], "outside_export_segment")
        self.assertEqual([row["id"] for row in report["unaddressed_topology"]], ["dynamic"])
        self.assertEqual([row["ip"] for row in report["unmatched_observations"]], ["192.0.2.99"])

    def test_requires_a_known_compose_network(self):
        result = self.run_compare("unmapped")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"unknown Compose network", result.stderr)

    @unittest.skipUnless(importlib.util.find_spec("dpkt"), "install the pcap extra")
    def test_pcap_arp_connects_single_tagged_goose_and_zeek_stays_observational(self):
        import dpkt

        fixture = json.loads((ROOT / "fixtures/d03.json").read_text())
        original = next(row for row in fixture["observations"] if "frame_hex" in row)
        frame = bytes.fromhex(original["frame_hex"])
        mac = frame[6:12]
        tagged = frame[:12] + bytes.fromhex("81000001") + frame[12:]
        arp = dpkt.arp.ARP(op=1, sha=mac, spa=ip_address("192.0.2.50").packed,
                           tha=bytes(6), tpa=ip_address("192.0.2.62").packed)
        arp_frame = dpkt.ethernet.Ethernet(dst=b"\xff" * 6, src=mac, type=0x0806, data=arp)
        with TemporaryDirectory() as directory:
            temporary = Path(directory)
            compose = temporary / "compose.yaml"
            pcap = temporary / "frames.pcap"
            zeek = temporary / "conn.log"
            compose.write_text(COMPOSE, encoding="utf-8")
            zeek.write_text(json.dumps({
                "uid": "fixture-uid", "ts": 1, "proto": "tcp", "service": "s7",
                "id.orig_h": "192.0.2.62", "id.orig_p": 32000,
                "id.resp_h": "192.0.2.50", "id.resp_p": 102,
            }), encoding="utf-8")
            with pcap.open("wb") as stream:
                writer = dpkt.pcap.Writer(stream)
                writer.writepkt(bytes(arp_frame), ts=1)
                writer.writepkt(tagged, ts=2)
            result = subprocess.run(
                [sys.executable, "-B", "-m", "ot_visibility", "compare", "--compose", str(compose),
                 "--pcap", str(pcap), "--zeek", str(zeek), "--segment", "station",
                 "--capture-id", "station-session"],
                cwd=ROOT,
                capture_output=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        report = json.loads(result.stdout)
        relay = next(row for row in report["devices"] if row["id"] == "relay")
        goose, = relay["verified_protocols"]
        self.assertEqual(goose["protocol"], "GOOSE")
        self.assertEqual({proof["capture_id"] for proof in goose["evidence"]}, {"station-session"})
        self.assertEqual({o["kind"] for o in relay["observed_traffic"]}, {"arp", "ethernet", "flow"})
        self.assertEqual({o["source"] for o in relay["observed_traffic"]}, {"pcap", "zeek"})
        self.assertEqual({o["capture_id"] for o in relay["observed_traffic"]}, {"station-session"})
        ethernet = next(o for o in relay["observed_traffic"] if o["kind"] == "ethernet")
        self.assertEqual(ethernet["attribution"], "same_capture_arp")
        self.assertNotIn("frame_hex", ethernet)

    def test_conflicting_arp_claims_do_not_attribute_a_mac_only_frame(self):
        from ot_visibility.analysis import analyze_sources

        first = "02:00:00:00:00:01"
        second = "02:00:00:00:00:02"
        address = "192.0.2.50"
        observations = [
            {"source": "pcap", "segment": "station", "reference": ref,
             "kind": "arp", "ip": address, "mac": mac}
            for ref, mac in (("arp1", first), ("arp2", second))
        ]
        observations.append({
            "source": "pcap", "segment": "station", "reference": "ethernet1",
            "kind": "ethernet", "ethertype": 0x88B8, "mac": first,
        })
        report = analyze_sources([("fixture", {
            "devices": [{"id": "relay", "segment": "station", "ip": address,
                         "role": "Relay", "declared_protocols": []}],
            "observations": observations,
        })], same_pcap=True)
        self.assertEqual(
            [row["reference"] for row in report["unmatched_observations"]], ["ethernet1"]
        )


    def test_arp_inference_stays_in_its_capture_when_references_recur(self):
        from ot_visibility.analysis import analyze_sources

        ip = "192.0.2.50"
        mac = "02:00:00:00:00:01"
        frame = {
            "source": "pcap", "segment": "station", "reference": "packet[1].ethernet",
            "kind": "ethernet", "ethertype": 0x88B8, "mac": mac,
        }
        observations = [
            {"source": "pcap", "segment": "station", "reference": "packet[2].arp",
             "kind": "arp", "ip": ip, "mac": mac, "capture_id": "first"},
            {**frame, "capture_id": "first"},
            {**frame, "capture_id": "second"},
            frame,
        ]
        report = analyze_sources([("fixture", {
            "devices": [{"id": "relay", "segment": "station", "ip": ip,
                         "role": "Relay", "declared_protocols": []}],
            "observations": observations,
        })])
        relay, = report["devices"]
        attached, = [row for row in relay["observed_traffic"] if row["kind"] == "ethernet"]
        self.assertEqual(attached["capture_id"], "first")
        self.assertEqual(attached["attribution"], "same_capture_arp")
        self.assertEqual(
            [row.get("capture_id") for row in report["unmatched_observations"]],
            [None, "second"],
        )

    def test_capture_id_requires_a_nonempty_label_and_a_capture_source(self):
        from ot_visibility.__main__ import compare
        from ot_visibility.analysis import InputError

        with self.assertRaisesRegex(InputError, "capture_id must be a nonempty"):
            compare(None, None, "station", pcap_path=Path("unused"), capture_id=" ")
        with self.assertRaisesRegex(InputError, "requires --pcap or --zeek"):
            compare(None, Path("unused"), "station", capture_id="orphan")
