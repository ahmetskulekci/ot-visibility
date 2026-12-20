import importlib.util
import json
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
