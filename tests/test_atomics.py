import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ot_visibility.analysis import InputError
from ot_visibility.atomics import load_atomics


class AtomicsTests(unittest.TestCase):
    def load(self, export, segment="station"):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "export.json"
            source.write_text(export if isinstance(export, str) else json.dumps(export), encoding="utf-8")
            return load_atomics(source, segment)

    def test_ports_and_metadata_remain_inventory_observations(self):
        host, port = self.load([{
            "ip": "192.0.2.50",
            "mac": "",
            "ports": [{"port": 102, "service": "S7comm / ISO-TSAP"}],
            "sources": ["AutoFP"],
            "services_protocols": ["S7comm / ISO-TSAP"],
            "first_seen": "2026-01-01 01:00:00",
            "unknown": "ignored",
        }])
        self.assertEqual(host["kind"], "asset")
        self.assertEqual(host["reference"], "asset[0]")
        self.assertEqual(host["segment"], "station")
        self.assertEqual(host["sources"], ["AutoFP"])
        self.assertEqual(host["first_seen"], "2026-01-01 01:00:00")
        self.assertNotIn("unknown", host)
        self.assertNotIn("mac", host)
        self.assertEqual(port["kind"], "port")
        self.assertEqual(port["reference"], "asset[0].ports[0]")
        self.assertEqual((port["port"], port["label"]), (102, "S7comm / ISO-TSAP"))

    def test_mac_only_asset_and_empty_export(self):
        asset, = self.load([{"mac": "02:00:00:00:00:01", "ip": None, "ports": []}])
        self.assertNotIn("ip", asset)
        self.assertEqual(asset["mac"], "02:00:00:00:00:01")
        self.assertEqual(self.load([]), [])

    def test_malformed_rows_report_index_without_values(self):
        for bad_asset, field in [
            ({"ip": "private-invalid-value"}, "ip"),
            ({"ip": "192.0.2.50", "ports": [{"port": True}]}, "ports[0]"),
            ({"ip": "192.0.2.50", "services_protocols": [17]}, "services_protocols"),
        ]:
            with self.subTest(field=field):
                with self.assertRaises(InputError) as error:
                    self.load([bad_asset])
                self.assertIn("asset[0]", str(error.exception))
                self.assertIn(field, str(error.exception))
                self.assertNotIn("private-invalid-value", str(error.exception))

    def test_unreadable_shape_and_empty_segment_raise_input_error(self):
        for export in ("{", '{"assets":[]}', "[NaN]"):
            with self.subTest(export=export), self.assertRaises(InputError):
                self.load(export)
        with self.assertRaises(InputError):
            self.load([], segment="")
