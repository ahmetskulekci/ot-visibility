import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest

from ot_visibility.__main__ import compare


@unittest.skipUnless(importlib.util.find_spec("yaml"), "install the compose extra")
class DualStackTests(unittest.TestCase):
    def compare_assets(self, source, assets):
        with TemporaryDirectory() as directory:
            compose = Path(directory) / "compose.yaml"
            atomics = Path(directory) / "assets.json"
            compose.write_text(dedent(source), encoding="utf-8")
            atomics.write_text(json.dumps(assets), encoding="utf-8")
            return compare(compose, atomics, "station")

    def test_both_families_match_one_device_with_mac_and_segment_checks(self):
        relay_mac = "02:00:00:00:00:50"
        competing_mac = "02:00:00:00:00:60"
        ipv6 = "2001:0DB8:0:0:0:0:0:50"
        report = self.compare_assets(f"""
            services:
              relay:
                networks:
                  station:
                    ipv4_address: 192.0.2.50
                    ipv6_address: 2001:db8::50
                    mac_address: {relay_mac}
                  isolated:
                    ipv4_address: 192.0.2.50
                    ipv6_address: 2001:db8::50
                    mac_address: 02:00:00:00:00:70
              competitor:
                networks:
                  station: {{mac_address: {competing_mac}}}
              isolated-peer:
                networks:
                  isolated: {{ipv6_address: 2001:db8::80}}
        """, [
            {"hostname": "ipv4", "ip": "192.0.2.50"},
            {"hostname": "ipv6", "ip": ipv6},
            {"hostname": "matching-mac", "ip": ipv6, "mac": "0200.0000.0050"},
            {"hostname": "competing-mac", "ip": ipv6, "mac": competing_mac},
            {"hostname": "unknown-mac", "ip": ipv6, "mac": "02:00:00:00:00:99"},
            {"hostname": "wrong-ipv6", "ip": "2001:db8::99", "mac": relay_mac},
            {"hostname": "isolated-peer", "ip": "2001:db8::80"},
        ])
        devices = {(row["segment"], row["id"]): row for row in report["devices"]}
        self.assertEqual(len(report["devices"]), 4)
        relay = devices["station", "relay"]
        self.assertEqual(relay["topology_addresses"], {
            "ip": "192.0.2.50", "ipv6": "2001:db8::50", "mac": relay_mac,
        })
        self.assertEqual([row["hostname"] for row in relay["observed_traffic"]], [
            "ipv4", "ipv6", "matching-mac",
        ])
        self.assertEqual(relay["observed_traffic"][1]["ip"], ipv6)
        self.assertNotIn("ipv6", relay["observed_traffic"][1])
        for key in (("station", "competitor"), ("isolated", "relay"), ("isolated", "isolated-peer")):
            self.assertEqual(devices[key]["observed_traffic"], [])
        self.assertEqual(devices["isolated", "relay"]["visibility"], "outside_export_segment")
        self.assertEqual([row["hostname"] for row in report["unmatched_observations"]], [
            "competing-mac", "unknown-mac", "wrong-ipv6", "isolated-peer",
        ])

    def test_single_stack_report_fields_and_mac_mismatch_checks(self):
        mac4 = "02:00:00:00:00:04"
        mac6 = "02:00:00:00:00:06"
        report = self.compare_assets(f"""
            services:
              ipv4-only:
                networks:
                  station: {{ipv4_address: 192.0.2.4, mac_address: {mac4}}}
              ipv6-only:
                networks:
                  station: {{ipv6_address: '2001:db8::6', mac_address: {mac6}}}
        """, [
            {"hostname": "ipv4", "ip": "192.0.2.4"},
            {"hostname": "ipv6", "ip": "2001:DB8:0::6"},
            {"hostname": "wrong-ipv4", "ip": "192.0.2.9", "mac": mac4},
            {"hostname": "wrong-ipv6", "ip": "2001:db8::9", "mac": mac6},
            {"hostname": "ipv6-on-ipv4-only", "ip": "2001:db8::4", "mac": mac4},
            {"hostname": "ipv4-on-ipv6-only", "ip": "192.0.2.6", "mac": mac6},
        ])
        ipv4_only, ipv6_only = report["devices"]
        self.assertEqual(ipv4_only["topology_addresses"], {"ip": "192.0.2.4", "mac": mac4})
        self.assertEqual(ipv6_only["topology_addresses"], {"ip": "2001:db8::6", "mac": mac6})
        self.assertEqual([row["hostname"] for row in ipv4_only["observed_traffic"]], ["ipv4"])
        self.assertEqual([row["hostname"] for row in ipv6_only["observed_traffic"]], ["ipv6"])
        self.assertEqual([row["hostname"] for row in report["unmatched_observations"]], [
            "wrong-ipv4", "wrong-ipv6", "ipv6-on-ipv4-only", "ipv4-on-ipv6-only",
        ])

    def test_unaddressed_topology_reports_explicit_metadata(self):
        report = self.compare_assets("""
            services:
              dynamic:
                networks: [station]
                x-ot-visibility: {role: gateway}
              host:
                network_mode: host
                x-ot-visibility: {role: relay, protocols: [GOOSE, MMS]}
              plain:
                networks: [station]
        """, [])
        self.assertEqual(report["devices"], [])
        self.assertEqual(report["unaddressed_topology"], [
            {"id": "dynamic", "segment": "station", "reason": "no usable static IP or MAC address",
             "role": "gateway"},
            {"id": "host", "segment": None, "reason": "network_mode has no mapped segment",
             "role": "relay", "declared_protocols": ["GOOSE", "MMS"]},
            {"id": "plain", "segment": "station", "reason": "no usable static IP or MAC address"},
        ])
