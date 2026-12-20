import ipaddress
import json
from pathlib import Path
import re
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
ETHERTYPE_GOOSE = 0x88B8


def parse_short_ber_sequence(payload: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(payload):
        if offset + 2 > len(payload):
            raise ValueError("Truncated BER TLV header")
        tag = payload[offset]
        if (tag & 0x1F) == 0x1F:
            raise ValueError("Multi-byte BER tag not expected in canonical fixture")
        length = payload[offset + 1]
        if length >= 0x80:
            raise ValueError("Only definite short-form BER length is allowed")
        start = offset + 2
        end = start + length
        if end > len(payload):
            raise ValueError("BER value exceeds parent container length")
        items.append((tag, payload[start:end]))
        offset = end
    return items


class FixtureContractTests(unittest.TestCase):
    def _load_fixture(self, name: str) -> dict:
        path = FIXTURES_DIR / name
        self.assertTrue(path.is_file(), f"Missing fixture file: {path}")
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertIsInstance(data, dict)
        return data

    def _assert_strict_int(self, value: object) -> None:
        self.assertIsInstance(value, int)
        self.assertNotIsInstance(value, bool)

    def test_fixture_json_structure_and_synthetic_addresses(self) -> None:
        fixture_names = ("d03.json", "hes-ied.json", "e02.json")
        seen_device_ids: set[str] = set()
        seen_device_ips: set[str] = set()
        seen_device_macs: set[str] = set()
        seen_obs_keys: set[tuple[str, str, str]] = set()

        for name in fixture_names:
            with self.subTest(fixture=name):
                data = self._load_fixture(name)
                self.assertEqual(set(data.keys()), {"devices", "observations"})
                self.assertIsInstance(data["devices"], list)
                self.assertIsInstance(data["observations"], list)
                self.assertEqual(len(data["devices"]), 1)
                self.assertGreaterEqual(len(data["observations"]), 1)

                dev = data["devices"][0]
                self.assertIsInstance(dev, dict)
                self.assertTrue({"id", "segment", "role", "declared_protocols"} <= set(dev.keys()))
                self.assertTrue(set(dev.keys()) <= {"id", "segment", "role", "ip", "mac", "declared_protocols"})
                for field in ("id", "segment", "role"):
                    self.assertIsInstance(dev[field], str)
                    self.assertTrue(dev[field].strip())

                self.assertIsInstance(dev["declared_protocols"], list)
                for proto in dev["declared_protocols"]:
                    self.assertIsInstance(proto, str)
                    self.assertTrue(proto.strip())

                has_ip = "ip" in dev
                has_mac = "mac" in dev
                self.assertTrue(has_ip or has_mac, "Device must declare at least one address")

                self.assertNotIn(dev["id"], seen_device_ids)
                seen_device_ids.add(dev["id"])

                if has_ip:
                    addr = ipaddress.ip_address(dev["ip"])
                    self.assertTrue(addr.is_reserved or addr.is_private)
                    self.assertNotIn(dev["ip"], seen_device_ips)
                    seen_device_ips.add(dev["ip"])

                if has_mac:
                    self.assertRegex(dev["mac"], MAC_RE)
                    first_octet = int(dev["mac"].split(":")[0], 16)
                    self.assertEqual(first_octet & 0x01, 0, "Device MAC must be unicast")
                    self.assertEqual(first_octet & 0x02, 0x02, "Device MAC must be locally administered synthetic MAC")
                    self.assertNotIn(dev["mac"], seen_device_macs)
                    seen_device_macs.add(dev["mac"])

                for obs in data["observations"]:
                    self.assertIsInstance(obs, dict)
                    for req in ("segment", "source", "reference", "kind"):
                        self.assertIn(req, obs)
                        self.assertIsInstance(obs[req], str)
                        self.assertTrue(obs[req].strip())

                    self.assertTrue("ip" in obs or "mac" in obs)
                    if "ip" in obs:
                        ipaddress.ip_address(obs["ip"])
                    if "mac" in obs:
                        self.assertRegex(obs["mac"], MAC_RE)

                    obs_key = (obs["segment"], obs["source"], obs["reference"])
                    self.assertNotIn(obs_key, seen_obs_keys)
                    seen_obs_keys.add(obs_key)

                    kind = obs["kind"]
                    if kind == "port":
                        self.assertTrue(
                            set(obs.keys()) <= {"segment", "source", "reference", "ip", "mac", "kind", "port", "label"}
                        )
                        self._assert_strict_int(obs["port"])
                        self.assertGreater(obs["port"], 0)
                        self.assertIsInstance(obs["label"], str)
                        self.assertTrue(obs["label"].strip())
                    elif kind == "arp":
                        self.assertEqual(
                            set(obs.keys()),
                            {"segment", "source", "reference", "ip", "mac", "kind"},
                        )
                    elif kind == "ethernet":
                        self.assertTrue(
                            set(obs.keys())
                            <= {"segment", "source", "reference", "ip", "mac", "kind", "ethertype", "frame_hex"}
                        )
                        self._assert_strict_int(obs["ethertype"])
                        if "frame_hex" in obs:
                            self.assertIsInstance(obs["frame_hex"], str)
                            self.assertTrue(obs["frame_hex"])
                    else:
                        self.fail(f"Unexpected observation kind: {kind}")

    def test_expected_fixture_separation(self) -> None:
        d03 = self._load_fixture("d03.json")
        hes = self._load_fixture("hes-ied.json")
        e02 = self._load_fixture("e02.json")

        d03_dev = d03["devices"][0]
        hes_dev = hes["devices"][0]
        e02_dev = e02["devices"][0]

        self.assertEqual(d03_dev["id"], "D03")
        self.assertEqual(d03_dev["role"], "Koruma IED")
        self.assertEqual(set(d03_dev["declared_protocols"]), {"MMS", "GOOSE"})

        port_rows = [o for o in d03["observations"] if o["kind"] == "port"]
        bare_eth_rows = [
            o for o in d03["observations"] if o["kind"] == "ethernet" and "frame_hex" not in o
        ]
        framed_eth_rows = [
            o for o in d03["observations"] if o["kind"] == "ethernet" and "frame_hex" in o
        ]
        self.assertEqual(len(port_rows), 1)
        self.assertEqual(port_rows[0]["port"], 102)
        self.assertIn("s7", port_rows[0]["label"].lower())
        self.assertTrue(
            "atomics" in port_rows[0]["source"].lower() or "atomics" in port_rows[0]["label"].lower()
        )
        self.assertEqual(len(bare_eth_rows), 1)
        self.assertEqual(bare_eth_rows[0]["ethertype"], ETHERTYPE_GOOSE)
        self.assertEqual(len(framed_eth_rows), 1)
        self.assertEqual(framed_eth_rows[0]["ethertype"], ETHERTYPE_GOOSE)
        self.assertNotEqual(bare_eth_rows[0]["reference"], framed_eth_rows[0]["reference"])

        self.assertNotEqual(hes_dev["segment"], d03_dev["segment"])
        self.assertNotEqual(hes_dev["mac"], d03_dev["mac"])
        self.assertIn("GOOSE", hes_dev["declared_protocols"])
        hes_goose_rows = [
            o for o in hes["observations"] if o["kind"] == "ethernet" and "frame_hex" in o
        ]
        self.assertEqual(len(hes_goose_rows), 1)
        self.assertEqual(hes_goose_rows[0]["ethertype"], ETHERTYPE_GOOSE)
        self.assertNotEqual(hes_goose_rows[0]["reference"], framed_eth_rows[0]["reference"])
        self.assertNotEqual(hes_goose_rows[0]["frame_hex"], framed_eth_rows[0]["frame_hex"])

        self.assertEqual(e02_dev["id"], "E02")
        self.assertEqual(e02_dev["role"], "Kesici")
        self.assertEqual(e02_dev["declared_protocols"], [])
        self.assertEqual([o["kind"] for o in e02["observations"]], ["arp"])
        self.assertEqual(e02["observations"][0]["ip"], e02_dev["ip"])
        self.assertEqual(e02["observations"][0]["mac"], e02_dev["mac"])

    def _validate_goose_frame(self, frame_hex: str, expected_mac: str, expected_ethertype: int) -> None:
        frame = bytes.fromhex(frame_hex)
        self.assertGreaterEqual(len(frame), 24)

        dst_mac = frame[0:6]
        src_mac = frame[6:12]
        ethertype = int.from_bytes(frame[12:14], "big")

        self.assertEqual(dst_mac[0:4], bytes.fromhex("010ccd01"))
        self.assertEqual(":".join(f"{b:02x}" for b in src_mac), expected_mac)
        self.assertNotIn(ethertype, (0x8100, 0x88A8))
        self.assertEqual(ethertype, expected_ethertype)
        self.assertEqual(ethertype, ETHERTYPE_GOOSE)

        goose_length = int.from_bytes(frame[16:18], "big")
        reserved1 = int.from_bytes(frame[18:20], "big")
        reserved2 = int.from_bytes(frame[20:22], "big")
        self.assertEqual(goose_length, len(frame) - 14)
        self.assertGreaterEqual(goose_length, 8)
        self.assertEqual(reserved1, 0)
        self.assertEqual(reserved2, 0)

        apdu = frame[22:]
        self.assertEqual(len(apdu), goose_length - 8)
        top_items = parse_short_ber_sequence(apdu)
        self.assertEqual(len(top_items), 1)
        wrapper_tag, wrapper_body = top_items[0]
        self.assertEqual(wrapper_tag, 0x61)

        fields = parse_short_ber_sequence(wrapper_body)
        tags = [tag for tag, _ in fields]
        mandatory_without_goid = [0x80, 0x81, 0x82, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0xAB]
        mandatory_with_goid = [0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0xAB]
        self.assertIn(tags, (mandatory_without_goid, mandatory_with_goid))
        field_map = dict(fields)

        for ref_tag in (0x80, 0x82):
            self.assertGreater(len(field_map[ref_tag]), 0)
            decoded_ref = field_map[ref_tag].decode("ascii")
            self.assertTrue(decoded_ref.isprintable())
        if 0x83 in field_map:
            self.assertGreater(len(field_map[0x83]), 0)
            self.assertTrue(field_map[0x83].decode("ascii").isprintable())

        self.assertEqual(len(field_map[0x84]), 8)
        for bool_tag in (0x87, 0x89):
            self.assertEqual(len(field_map[bool_tag]), 1)

        for int_tag in (0x81, 0x85, 0x86, 0x88, 0x8A):
            raw_int = field_map[int_tag]
            self.assertGreater(len(raw_int), 0)
            self.assertEqual(raw_int[0] & 0x80, 0, f"Tag 0x{int_tag:02x} must be nonnegative")
            val = int.from_bytes(raw_int, "big", signed=True)
            self.assertGreaterEqual(val, 0)

        num_entries = int.from_bytes(field_map[0x8A], "big", signed=True)
        self.assertEqual(num_entries, 1)

        all_data_elements = parse_short_ber_sequence(field_map[0xAB])
        self.assertEqual(len(all_data_elements), num_entries)
        elem_tag, elem_val = all_data_elements[0]
        self.assertGreater(elem_tag, 0)
        self.assertGreater(len(elem_val), 0)

    def test_synthetic_goose_frames_are_valid_and_consistent(self) -> None:
        for name in ("d03.json", "hes-ied.json"):
            with self.subTest(fixture=name):
                data = self._load_fixture(name)
                dev = data["devices"][0]
                framed = [o for o in data["observations"] if o["kind"] == "ethernet" and "frame_hex" in o]
                self.assertEqual(len(framed), 1)
                obs = framed[0]
                self.assertEqual(obs["mac"], dev["mac"])
                self._validate_goose_frame(
                    frame_hex=obs["frame_hex"],
                    expected_mac=obs["mac"],
                    expected_ethertype=obs["ethertype"],
                )


if __name__ == "__main__":
    unittest.main()
