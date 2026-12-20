import ipaddress
import json
from pathlib import Path
import unittest


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
NAMES = ("d03.json", "hes-ied.json", "e02.json")
GOOSE = 0x88B8


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class FixtureContractTests(unittest.TestCase):
    def test_fixture_json_structure_and_synthetic_addresses(self):
        for name in NAMES:
            with self.subTest(fixture=name):
                fixture = load(name)
                self.assertEqual(set(fixture), {"devices", "observations"})
                device, = fixture["devices"]
                for field in ("id", "segment", "role"):
                    self.assertTrue(device[field])
                self.assertTrue(all(isinstance(p, str) for p in device["declared_protocols"]))
                keys = set()
                for record in [device, *fixture["observations"]]:
                    if "ip" in record:
                        self.assertIn(ipaddress.ip_address(record["ip"]), ipaddress.ip_network("192.0.2.0/24"))
                    if "mac" in record:
                        self.assertEqual(int(record["mac"][:2], 16) & 3, 2)
                    self.assertEqual(record["segment"], device["segment"])
                for observation in fixture["observations"]:
                    key = (observation["segment"], observation["source"], observation["reference"])
                    self.assertNotIn(key, keys)
                    keys.add(key)

    def test_expected_fixture_separation(self):
        d03 = load("d03.json")
        port, bare_ethernet, frame = d03["observations"]
        self.assertEqual((port["kind"], port["port"]), ("port", 102))
        self.assertIn("S7", port["label"])
        self.assertIn("MMS", d03["devices"][0]["declared_protocols"])
        self.assertNotIn("frame_hex", bare_ethernet)
        self.assertEqual(bare_ethernet["ethertype"], GOOSE)
        self.assertIn("frame_hex", frame)

        hes, = load("hes-ied.json")["observations"]
        self.assertNotEqual((hes["segment"], hes["mac"]), (frame["segment"], frame["mac"]))
        self.assertIn("frame_hex", hes)

        e02, = load("e02.json")["observations"]
        self.assertEqual(e02["kind"], "arp")

    def test_synthetic_goose_frames_are_valid_and_consistent(self):
        for name in ("d03.json", "hes-ied.json"):
            with self.subTest(fixture=name):
                fixture = load(name)
                record, = (record for record in fixture["observations"] if "frame_hex" in record)
                frame = bytes.fromhex(record["frame_hex"])
                self.assertEqual(frame[6:12].hex(":"), fixture["devices"][0]["mac"])
                self.assertEqual(frame[6:12].hex(":"), record["mac"])
                self.assertEqual(int.from_bytes(frame[12:14], "big"), record["ethertype"])
                self.assertEqual(int.from_bytes(frame[16:18], "big"), len(frame) - 14)
                self.assertEqual(frame[22], 0x61)
                self.assertEqual(frame[23], len(frame) - 24)
