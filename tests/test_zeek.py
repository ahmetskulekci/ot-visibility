import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ot_visibility.analysis import InputError
from ot_visibility.zeek import load_zeek


TCP = {
    "ts": 1735689600.125,
    "uid": "CtcpSynthetic01",
    "id.orig_h": "192.0.2.10",
    "id.orig_p": 49152,
    "id.resp_h": "198.51.100.20",
    "id.resp_p": 102,
    "proto": "tcp",
    "service": "s7comm",
    "conn_state": "SF",
    "orig_pkts": 4,
    "resp_pkts": 3,
    "source": "synthetic-input-label",
    "payload": None,
}

UDP = {
    "ts": 1735689601,
    "uid": "CudpSynthetic02",
    "id.orig_h": "203.0.113.30",
    "id.orig_p": 55322,
    "id.resp_h": "198.51.100.40",
    "id.resp_p": 53,
    "proto": "udp",
    "service": "dns",
    "conn_state": "SF",
    "orig_pkts": 1,
    "resp_pkts": 1,
}


class ZeekTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(dir=Path.cwd()))
        self.path = Path(directory) / "conn.log"

    def load(self, contents, segment="station"):
        if isinstance(contents, str):
            contents = contents.encode("utf-8")
        self.path.write_bytes(contents)
        return load_zeek(self.path, segment)

    def assert_bad_row(self, contents, detail):
        with self.assertRaises(InputError) as error:
            self.load(b"\n" + json.dumps(TCP).encode() + b"\n" + contents)
        message = str(error.exception)
        self.assertTrue(message.startswith(f"{self.path}:3:"), message)
        self.assertIn(detail, message)
        self.assertNotIn("invalid-value-marker", message)

    def test_tcp_and_udp_emit_both_endpoints_in_physical_line_order(self):
        contents = f"\n{json.dumps(TCP)}\r\n \t\r\n{json.dumps(UDP)}"
        observations = self.load(contents, segment="control")
        self.assertEqual(len(observations), 4)
        for start, line, row in ((0, 2, TCP), (2, 4, UDP)):
            for offset, local, peer in ((0, "orig", "resp"), (1, "resp", "orig")):
                self.assertEqual(observations[start + offset], {
                    "kind": "flow",
                    "source": "zeek",
                    "segment": "control",
                    "reference": f"conn[{line}].{local}",
                    "transport": row["proto"],
                    "timestamp": row["ts"],
                    "flow_id": row["uid"],
                    "service": row["service"],
                    "ip": row[f"id.{local}_h"],
                    "peer_ip": row[f"id.{peer}_h"],
                    "local_port": row[f"id.{local}_p"],
                    "peer_port": row[f"id.{peer}_p"],
                })

    def test_out_of_scope_protocol_and_optional_fields(self):
        icmp = TCP | {"proto": "icmp", "id.orig_p": 8, "id.resp_p": 0, "service": "-"}
        observations = self.load(f"{json.dumps(icmp)}\n{json.dumps(UDP)}")
        self.assertEqual([row["reference"] for row in observations], ["conn[2].orig", "conn[2].resp"])
        for optional in ({}, {"service": None}, {"service": "-"}):
            with self.subTest(optional=optional):
                row = {key: value for key, value in UDP.items() if key not in ("service", "uid")}
                for observation in self.load(json.dumps(row | optional)):
                    self.assertNotIn("flow_id", observation)
                    self.assertNotIn("service", observation)

    def test_invalid_json_shape_and_utf8(self):
        for contents, detail in (
            (b'{"uid":"invalid-value-marker",}', "invalid conn.log JSON"),
            (b'[]', "JSON object"),
            (b'{"uid":"invalid-value-marker\xff"}', "UTF-8"),
        ):
            with self.subTest(detail=detail):
                self.assert_bad_row(contents, detail)

    def test_invalid_connection_fields(self):
        for field, value in (
            ("proto", None), ("proto", ""), ("id.orig_h", "invalid-value-marker"),
            ("id.resp_h", 42), ("id.orig_p", True), ("id.resp_p", 65536),
            ("ts", -1), ("ts", False), ("ts", "1735689600"),
            ("uid", 42), ("service", []),
        ):
            with self.subTest(field=field, value=value):
                self.assert_bad_row(json.dumps(TCP | {field: value}).encode(), field)
        for field in ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "ts", "proto"):
            with self.subTest(missing=field):
                row = TCP.copy()
                del row[field]
                self.assert_bad_row(json.dumps(row).encode(), field)
        for timestamp in (b'NaN', b'Infinity', b'1e999'):
            with self.subTest(timestamp=timestamp):
                row = json.dumps(TCP).encode().replace(b'1735689600.125', timestamp)
                detail = "ts" if timestamp == b'1e999' else "invalid conn.log JSON"
                self.assert_bad_row(row, detail)

    def test_tsv_has_a_format_error(self):
        for row in (b'#separator \\x09', b'1735689600.125\tCtcpSynthetic01\t192.0.2.10'):
            with self.subTest(row=row):
                self.assert_bad_row(row, "Zeek TSV is unsupported")

    def test_empty_input_and_invalid_segment(self):
        self.assertEqual(self.load(""), [])
        self.assertEqual(self.load("\n \t\r\n"), [])
        for segment in ("", " \t", None, "\ud800"):
            with self.subTest(segment=segment), self.assertRaises(InputError) as error:
                self.load("", segment=segment)
            self.assertIn(f"{self.path}: segment", str(error.exception))
