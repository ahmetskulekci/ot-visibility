import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from test_fixtures import FIXTURES, NAMES, load


class CliAcceptanceTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def run_cli(self, *paths):
        return subprocess.run(
            [sys.executable, "-B", "-m", "ot_visibility", "analyze", *map(str, paths)],
            cwd=FIXTURES.parent,
            capture_output=True,
        )

    def fixture(self, payload, name="input.json"):
        path = self.directory / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def report(self, result):
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        report = json.loads(result.stdout)
        self.assertEqual(report["schema_version"], 1)
        return report

    def test_main_fixtures_keep_proof_separate_from_port_and_arp(self):
        result = self.run_cli(*(FIXTURES / name for name in NAMES))
        report = self.report(result)
        devices = {device["id"]: device for device in report["devices"]}
        self.assertEqual(set(devices), {"D03", "HES-IED", "E02"})
        self.assertEqual(report["unmatched_observations"], [])
        for name in NAMES:
            data = load(name)
            declaration, = data["devices"]
            row = devices[declaration["id"]]
            self.assertEqual(row["expected_role"], declaration["role"])
            self.assertEqual(row["declared_protocols"], declaration["declared_protocols"])
            seen = {item["reference"]: item for item in row["observed_traffic"]}
            self.assertEqual(set(seen), {item["reference"] for item in data["observations"]})
            proofs = []
            for observation in data["observations"]:
                details = {k: v for k, v in observation.items() if k != "frame_hex"}
                self.assertEqual(seen[observation["reference"]], details)
                if "frame_hex" in observation:
                    self.assertNotIn(observation["frame_hex"].encode(), result.stdout)
                    proofs.append({"source": observation["source"], "reference": observation["reference"]})
            expected = [{"protocol": "GOOSE", "evidence": proofs}] if proofs else []
            self.assertEqual(row["verified_protocols"], expected)

    def test_ports_and_declarations_do_not_verify_protocols(self):
        data = load("d03.json")
        port = data["observations"][0]
        data["devices"][0]["declared_protocols"] = ["Modbus", "MMS", "S7"]
        data["observations"] = [
            port,
            dict(port, reference="mms-hint", label="MMS"),
            dict(port, reference="modbus-hint", label="Modbus TCP", port=502),
        ]
        row, = self.report(self.run_cli(self.fixture(data)))["devices"]
        self.assertEqual(len(row["observed_traffic"]), 3)
        self.assertEqual(row["verified_protocols"], [])

    def test_input_order_and_duplicate_import_do_not_change_the_report(self):
        paths = [FIXTURES / name for name in NAMES]
        standard = self.run_cli(*paths)
        self.report(standard)
        self.assertEqual(standard.stdout, self.run_cli(*reversed(paths)).stdout)
        self.assertEqual(standard.stdout, self.run_cli(*paths, *paths).stdout)

        data = load("d03.json")
        framed = data["observations"][-1]
        data["observations"] = [framed, dict(framed), dict(framed, reference="second-frame")]
        row, = self.report(self.run_cli(self.fixture(data)))["devices"]
        self.assertEqual(len(row["observed_traffic"]), 2)
        proof, = row["verified_protocols"]
        self.assertEqual({item["reference"] for item in proof["evidence"]}, {framed["reference"], "second-frame"})

    def test_segment_scoped_addresses_and_ambiguous_attribution(self):
        data = load("d03.json")
        device, = data["devices"]
        peer = dict(device, id="OTHER-SEGMENT", segment="other-segment")
        neighbor = dict(device, id="NEIGHBOR", ip="192.0.2.200", mac="02:00:5e:01:00:33")
        data["devices"].extend((peer, neighbor))
        port, _, frame = data["observations"]
        data["observations"] = [
            port,
            frame,
            dict(port, segment=peer["segment"]),
            dict(port, segment="unmapped"),
            dict(port, reference="ambiguous", mac=neighbor["mac"]),
        ]
        report = self.report(self.run_cli(self.fixture(data)))
        rows = {row["id"]: len(row["observed_traffic"]) for row in report["devices"]}
        self.assertEqual(rows, {"D03": 2, "OTHER-SEGMENT": 1, "NEIGHBOR": 0})
        self.assertEqual({item["segment"] for item in report["unmatched_observations"]}, {"unmapped", device["segment"]})
        self.assertIn("ambiguous", {item["reference"] for item in report["unmatched_observations"]})

    def test_invalid_and_unsupported_frames_remain_observations(self):
        data = load("d03.json")
        observation = data["observations"][-1]
        original = bytes.fromhex(observation["frame_hex"])

        def replace_at(offset, replacement):
            return original[:offset] + replacement + original[offset + len(replacement):]

        fields = {}
        offset = 24
        while offset < len(original):
            fields[original[offset]] = offset
            offset += 2 + original[offset + 1]

        cases = {
            "bare": {},
            "invalid hex": {"frame_hex": "zz"},
            "truncated": {"frame_hex": original[:-1].hex()},
            "wrong source": {"frame_hex": replace_at(6, bytes.fromhex("020000000001")).hex()},
            "wrong length": {"frame_hex": replace_at(16, b"\x00\x01").hex()},
            "wrong wrapper": {"frame_hex": replace_at(22, b"\x60").hex()},
            "long BER length": {"frame_hex": replace_at(23, b"\x81").hex()},
            "missing stNum": {"frame_hex": replace_at(fields[0x85], b"\x8b").hex()},
            "negative stNum": {"frame_hex": replace_at(fields[0x85] + 2, b"\xff").hex()},
            "entry count mismatch": {"frame_hex": replace_at(fields[0x8A] + 2, b"\x02").hex()},
            "VLAN": {"frame_hex": replace_at(12, b"\x81\x00").hex(), "ethertype": 0x8100},
        }
        for label, changes in cases.items():
            with self.subTest(case=label):
                row = {key: value for key, value in observation.items() if key != "frame_hex"}
                row.update(changes)
                trial = dict(data, observations=[row])
                result = self.run_cli(self.fixture(trial))
                observed, = self.report(result)["devices"]
                self.assertEqual(len(observed["observed_traffic"]), 1)
                self.assertEqual(observed["verified_protocols"], [])
                self.assertNotIn("frame_hex", observed["observed_traffic"][0])

    def test_conflicting_reuse_of_observation_key_returns_user_error(self):
        data = load("d03.json")
        port = data["observations"][0]
        data["observations"].append(dict(port, label="different label"))
        result = self.run_cli(self.fixture(data))
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"conflicting reuse of record key", result.stderr)
        self.assertEqual(result.stdout, b"")

    def assert_compare_missing_dependency(self, module, message):
        compose = self.fixture({
            "services": {"relay": {"networks": ["station"]}},
            "networks": {"station": {}},
        }, name="compose.yaml")
        # A None entry makes Python reject the import even when the package is installed.
        script = """\
import runpy
import sys

sys.modules[sys.argv.pop(1)] = None
runpy.run_module("ot_visibility", run_name="__main__", alter_sys=True)
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, module, "compare",
             "--compose", str(compose), "--pcap", str(self.directory / "capture.pcap"),
             "--segment", "station"],
            cwd=FIXTURES.parent,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 2, result.stderr.decode())
        self.assertEqual(result.stdout, b"")
        self.assertIn(message, result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_compare_requires_pyyaml(self):
        self.assert_compare_missing_dependency("yaml", b"Compose support requires pip install '.[compose]'")

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "install the compose extra")
    def test_compare_requires_dpkt_for_pcap(self):
        self.assert_compare_missing_dependency("dpkt", b"PCAP support requires pip install '.[pcap]'")
