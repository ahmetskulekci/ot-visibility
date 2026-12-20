import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"
D03_PATH = FIXTURES_DIR / "d03.json"
HES_PATH = FIXTURES_DIR / "hes-ied.json"
E02_PATH = FIXTURES_DIR / "e02.json"
ETHERTYPE_GOOSE = 0x88B8
ETHERTYPE_VLAN = 0x8100


def _tlv(tag: int, value: bytes) -> bytes:
    if not (0 <= len(value) < 0x80):
        raise ValueError("Short-form BER TLV requires length < 128")
    return bytes([tag, len(value)]) + value


def _default_apdu_fields(
    *,
    gocb_ref: bytes = b"TESTIED/LLN0$GO$gcb01",
    ttl_ms: int = 2000,
    dat_set: bytes = b"TESTIED/LLN0$dsGoose1",
    go_id: bytes | None = b"TEST_GOOSE_01",
    utc_time: bytes = bytes.fromhex("660000000000000a"),
    st_num: bytes = b"\x01",
    sq_num: bytes = b"\x01",
    simulation: bytes = b"\x00",
    conf_rev: bytes = b"\x01",
    nds_com: bytes = b"\x00",
    num_entries: bytes = b"\x01",
    all_data: bytes | None = None,
) -> list[tuple[int, bytes]]:
    fields: list[tuple[int, bytes]] = [
        (0x80, gocb_ref),
        (0x81, ttl_ms.to_bytes(2, "big")),
        (0x82, dat_set),
    ]
    if go_id is not None:
        fields.append((0x83, go_id))
    fields.extend(
        [
            (0x84, utc_time),
            (0x85, st_num),
            (0x86, sq_num),
            (0x87, simulation),
            (0x88, conf_rev),
            (0x89, nds_com),
            (0x8A, num_entries),
            (0xAB, _tlv(0x83, b"\x00") if all_data is None else all_data),
        ]
    )
    return fields


def build_goose_frame_hex(
    *,
    src_mac: str,
    dst_mac: str = "01:0c:cd:01:00:10",
    appid: int = 0x0010,
    wrapper_tag: int = 0x61,
    long_form_wrapper_len: bool = False,
    declared_length_override: int | None = None,
    vlan_tci: int | None = None,
    apdu_fields: list[tuple[int, bytes]] | None = None,
) -> str:
    dst = bytes.fromhex(dst_mac.replace(":", ""))
    src = bytes.fromhex(src_mac.replace(":", ""))
    fields = _default_apdu_fields() if apdu_fields is None else apdu_fields
    apdu_body = b"".join(_tlv(tag, val) for tag, val in fields)
    if long_form_wrapper_len:
        apdu = bytes([wrapper_tag, 0x81, len(apdu_body)]) + apdu_body
    else:
        apdu = _tlv(wrapper_tag, apdu_body)

    goose_len = (8 + len(apdu)) if declared_length_override is None else declared_length_override
    fixed_hdr = appid.to_bytes(2, "big") + goose_len.to_bytes(2, "big") + b"\x00\x00\x00\x00"
    if vlan_tci is not None:
        eth_hdr = (
            dst
            + src
            + ETHERTYPE_VLAN.to_bytes(2, "big")
            + vlan_tci.to_bytes(2, "big")
            + ETHERTYPE_GOOSE.to_bytes(2, "big")
        )
    else:
        eth_hdr = dst + src + ETHERTYPE_GOOSE.to_bytes(2, "big")
    return (eth_hdr + fixed_hdr + apdu).hex()


class CliAcceptanceTests(unittest.TestCase):
    def _run_cli(self, *paths: Path | str) -> subprocess.CompletedProcess[bytes]:
        cmd = [sys.executable, "-B", "-m", "ot_visibility", "analyze", *(str(p) for p in paths)]
        return subprocess.run(
            cmd,
            cwd=REPO_ROOT,
            capture_output=True,
            check=False,
        )

    def _parse_ok_output(self, proc: subprocess.CompletedProcess[bytes]) -> dict:
        if proc.returncode != 0:
            stderr_text = proc.stderr.decode("utf-8", errors="replace")
            self.fail(f"Expected exit code 0, got {proc.returncode}. stderr: {stderr_text}")
        stdout_text = proc.stdout.decode("utf-8")
        data = json.loads(stdout_text)
        self.assertIsInstance(data, dict)
        self.assertEqual(set(data.keys()), {"schema_version", "devices", "unmatched_observations"})
        self.assertIs(type(data["schema_version"]), int)
        self.assertEqual(data["schema_version"], 1)
        self.assertIsInstance(data["devices"], list)
        self.assertIsInstance(data["unmatched_observations"], list)
        return data

    def _write_temp_fixture(self, directory: Path, name: str, payload: dict) -> Path:
        path = directory / name
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path

    def test_main_fixtures_goose_proofs_e02_arp_and_no_unverified_claims(self) -> None:
        before_bytes = {p: p.read_bytes() for p in (D03_PATH, HES_PATH, E02_PATH)}
        d03_input = json.loads(before_bytes[D03_PATH].decode("utf-8"))
        hes_input = json.loads(before_bytes[HES_PATH].decode("utf-8"))

        proc = self._run_cli(D03_PATH, HES_PATH, E02_PATH)
        report = self._parse_ok_output(proc)

        for path, original in before_bytes.items():
            self.assertEqual(path.read_bytes(), original, f"Input fixture mutated: {path}")

        stdout_lower = proc.stdout.decode("utf-8").lower()
        for src_doc in (d03_input, hes_input):
            for obs in src_doc["observations"]:
                if "frame_hex" in obs:
                    self.assertNotIn(obs["frame_hex"].lower(), stdout_lower)

        self.assertEqual(report["unmatched_observations"], [])
        devices_by_id = {row["id"]: row for row in report["devices"]}
        self.assertEqual(set(devices_by_id.keys()), {"D03", "HES-IED", "E02"})

        for dev_id, row in devices_by_id.items():
            self.assertEqual(
                set(row.keys()),
                {
                    "id",
                    "segment",
                    "expected_role",
                    "declared_protocols",
                    "observed_traffic",
                    "verified_protocols",
                },
            )
            for vp in row["verified_protocols"]:
                self.assertNotIn(
                    vp["protocol"].upper(),
                    {"MODBUS", "MMS", "S7"},
                    f"Device {dev_id} emitted forbidden unverified protocol claim: {vp}",
                )
                self.assertEqual(vp["protocol"], "GOOSE")

        d03_row = devices_by_id["D03"]
        self.assertEqual(d03_row["expected_role"], "Koruma IED")
        self.assertEqual(set(d03_row["declared_protocols"]), {"MMS", "GOOSE"})
        self.assertEqual(len(d03_row["observed_traffic"]), 3)
        d03_obs_by_ref = {o["reference"]: o for o in d03_row["observed_traffic"]}
        self.assertEqual(
            set(d03_obs_by_ref.keys()),
            {"atomics-d03-tcp102", "d03-ethertype-88b8", "d03-goose-frame-01"},
        )
        self.assertEqual(d03_obs_by_ref["atomics-d03-tcp102"]["kind"], "port")
        self.assertEqual(d03_obs_by_ref["atomics-d03-tcp102"]["port"], 102)
        self.assertIn("S7", d03_obs_by_ref["atomics-d03-tcp102"]["label"])
        self.assertEqual(d03_obs_by_ref["d03-ethertype-88b8"]["kind"], "ethernet")
        self.assertEqual(d03_obs_by_ref["d03-ethertype-88b8"]["ethertype"], ETHERTYPE_GOOSE)
        self.assertNotIn("frame_hex", d03_obs_by_ref["d03-goose-frame-01"])

        self.assertEqual(
            d03_row["verified_protocols"],
            [
                {
                    "protocol": "GOOSE",
                    "evidence": [
                        {
                            "source": "l2-capture",
                            "reference": "d03-goose-frame-01",
                        }
                    ],
                }
            ],
        )

        hes_row = devices_by_id["HES-IED"]
        self.assertEqual(hes_row["expected_role"], "HES IED")
        self.assertNotEqual(hes_row["segment"], d03_row["segment"])
        self.assertEqual(
            hes_row["verified_protocols"],
            [
                {
                    "protocol": "GOOSE",
                    "evidence": [
                        {
                            "source": "hes-l2-capture",
                            "reference": "hes-goose-frame-01",
                        }
                    ],
                }
            ],
        )
        self.assertNotEqual(
            d03_row["verified_protocols"][0]["evidence"],
            hes_row["verified_protocols"][0]["evidence"],
        )

        e02_row = devices_by_id["E02"]
        self.assertEqual(e02_row["expected_role"], "Kesici")
        self.assertEqual(e02_row["declared_protocols"], [])
        self.assertEqual(e02_row["verified_protocols"], [])
        self.assertEqual(len(e02_row["observed_traffic"]), 1)
        e02_obs = e02_row["observed_traffic"][0]
        self.assertEqual(e02_obs["kind"], "arp")
        self.assertEqual(e02_obs["source"], "arp-cache")
        self.assertEqual(e02_obs["reference"], "arp-e02-01")

    def test_no_modbus_mms_or_s7_claims_from_declarations_ports_or_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = self._write_temp_fixture(
                Path(tmp),
                "hints-only.json",
                {
                    "devices": [
                        {
                            "id": "PLC-01",
                            "segment": "ctrl-lan",
                            "role": "Kontrolor",
                            "ip": "192.0.2.90",
                            "mac": "02:00:5e:90:00:01",
                            "declared_protocols": ["Modbus", "MMS", "S7"],
                        }
                    ],
                    "observations": [
                        {
                            "segment": "ctrl-lan",
                            "source": "scanner-hint",
                            "reference": "tcp-502-modbus",
                            "ip": "192.0.2.90",
                            "kind": "port",
                            "port": 502,
                            "label": "Modbus TCP",
                        },
                        {
                            "segment": "ctrl-lan",
                            "source": "atomics",
                            "reference": "tcp-102-s7",
                            "ip": "192.0.2.90",
                            "kind": "port",
                            "port": 102,
                            "label": "AtomICS S7",
                        },
                        {
                            "segment": "ctrl-lan",
                            "source": "passive-meta",
                            "reference": "tcp-102-mms",
                            "ip": "192.0.2.90",
                            "kind": "port",
                            "port": 102,
                            "label": "IEC 61850 MMS",
                        },
                    ],
                },
            )
            report = self._parse_ok_output(self._run_cli(fixture))
            self.assertEqual(len(report["devices"]), 1)
            dev = report["devices"][0]
            self.assertEqual(len(dev["observed_traffic"]), 3)
            self.assertEqual(dev["verified_protocols"], [])

    def test_reverse_order_and_duplicate_import_produce_identical_bytes(self) -> None:
        forward = self._run_cli(D03_PATH, HES_PATH, E02_PATH)
        reverse = self._run_cli(E02_PATH, HES_PATH, D03_PATH)
        repeated = self._run_cli(D03_PATH, HES_PATH, E02_PATH, D03_PATH, HES_PATH, E02_PATH)

        self._parse_ok_output(forward)
        self._parse_ok_output(reverse)
        self._parse_ok_output(repeated)

        self.assertEqual(forward.stdout, reverse.stdout)
        self.assertEqual(forward.stdout, repeated.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            mac = "02:00:5e:40:00:05"
            frame_a = build_goose_frame_hex(src_mac=mac, appid=0x0021)
            frame_b = build_goose_frame_hex(
                src_mac=mac,
                appid=0x0022,
                apdu_fields=_default_apdu_fields(sq_num=b"\x02"),
            )
            obs_a = {
                "segment": "dedup-lan",
                "source": "tap-a",
                "reference": "goose-ref-a",
                "mac": mac,
                "kind": "ethernet",
                "ethertype": ETHERTYPE_GOOSE,
                "frame_hex": frame_a,
            }
            obs_b = {
                "segment": "dedup-lan",
                "source": "tap-a",
                "reference": "goose-ref-b",
                "mac": mac,
                "kind": "ethernet",
                "ethertype": ETHERTYPE_GOOSE,
                "frame_hex": frame_b,
            }
            fixture = self._write_temp_fixture(
                Path(tmp),
                "replay-and-distinct.json",
                {
                    "devices": [
                        {
                            "id": "IED-DEDUP",
                            "segment": "dedup-lan",
                            "role": "Koruma IED",
                            "mac": mac,
                            "declared_protocols": ["GOOSE"],
                        }
                    ],
                    "observations": [obs_a, dict(obs_a), obs_b],
                },
            )
            report = self._parse_ok_output(self._run_cli(fixture))
            dev = report["devices"][0]
            self.assertEqual(len(dev["observed_traffic"]), 2)
            self.assertEqual(len(dev["verified_protocols"]), 1)
            evidence = dev["verified_protocols"][0]["evidence"]
            self.assertEqual(len(evidence), 2)
            self.assertEqual(
                {(e["source"], e["reference"]) for e in evidence},
                {("tap-a", "goose-ref-a"), ("tap-a", "goose-ref-b")},
            )

    def test_l2_mac_matching_segment_scope_and_ambiguous_unmatched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mac_only_addr = "02:00:5e:50:00:01"
            dual_mac_addr = "02:00:5e:50:00:02"
            unknown_mac_addr = "02:00:5e:50:00:99"

            fixture = self._write_temp_fixture(
                Path(tmp),
                "l2-matching.json",
                {
                    "devices": [
                        {
                            "id": "L2-ONLY-IED",
                            "segment": "process-bus-a",
                            "role": "Koruma IED",
                            "mac": mac_only_addr,
                            "declared_protocols": ["GOOSE"],
                        },
                        {
                            "id": "DUAL-ADDR-IED",
                            "segment": "process-bus-a",
                            "role": "Olcu IED",
                            "ip": "192.0.2.61",
                            "mac": dual_mac_addr,
                            "declared_protocols": ["GOOSE"],
                        },
                    ],
                    "observations": [
                        {
                            "segment": "process-bus-a",
                            "source": "span-1",
                            "reference": "match-l2-only",
                            "mac": mac_only_addr,
                            "kind": "ethernet",
                            "ethertype": ETHERTYPE_GOOSE,
                            "frame_hex": build_goose_frame_hex(src_mac=mac_only_addr, appid=0x0031),
                        },
                        {
                            "segment": "process-bus-a",
                            "source": "span-1",
                            "reference": "match-dual-by-mac",
                            "mac": dual_mac_addr,
                            "kind": "ethernet",
                            "ethertype": ETHERTYPE_GOOSE,
                        },
                        {
                            "segment": "process-bus-b",
                            "source": "span-2",
                            "reference": "wrong-segment-same-mac",
                            "mac": mac_only_addr,
                            "kind": "ethernet",
                            "ethertype": ETHERTYPE_GOOSE,
                            "frame_hex": build_goose_frame_hex(src_mac=mac_only_addr, appid=0x0032),
                        },
                        {
                            "segment": "process-bus-a",
                            "source": "span-1",
                            "reference": "unknown-mac-same-segment",
                            "mac": unknown_mac_addr,
                            "kind": "ethernet",
                            "ethertype": ETHERTYPE_GOOSE,
                        },
                        {
                            "segment": "process-bus-a",
                            "source": "arp-probe",
                            "reference": "ambiguous-ip-and-mac",
                            "ip": "192.0.2.61",
                            "mac": mac_only_addr,
                            "kind": "arp",
                        },
                    ],
                },
            )
            report = self._parse_ok_output(self._run_cli(fixture))
            by_id = {d["id"]: d for d in report["devices"]}

            l2_dev = by_id["L2-ONLY-IED"]
            self.assertEqual([o["reference"] for o in l2_dev["observed_traffic"]], ["match-l2-only"])
            self.assertEqual(
                l2_dev["verified_protocols"],
                [
                    {
                        "protocol": "GOOSE",
                        "evidence": [{"source": "span-1", "reference": "match-l2-only"}],
                    }
                ],
            )

            dual_dev = by_id["DUAL-ADDR-IED"]
            self.assertEqual([o["reference"] for o in dual_dev["observed_traffic"]], ["match-dual-by-mac"])
            self.assertEqual(dual_dev["verified_protocols"], [])

            unmatched_refs = {o["reference"] for o in report["unmatched_observations"]}
            self.assertEqual(
                unmatched_refs,
                {
                    "wrong-segment-same-mac",
                    "unknown-mac-same-segment",
                    "ambiguous-ip-and-mac",
                },
            )
            for row in report["unmatched_observations"]:
                self.assertNotIn("frame_hex", row)

    def test_bare_ethertype_and_invalid_or_unsupported_goose_do_not_verify(self) -> None:
        mac = "02:00:5e:60:00:07"
        other_mac = "02:00:5e:60:00:08"

        def make_payload(obs_extra: dict) -> dict:
            obs = {
                "segment": "test-lan",
                "source": "capture",
                "reference": "obs-01",
                "mac": mac,
                "kind": "ethernet",
                "ethertype": ETHERTYPE_GOOSE,
            }
            obs.update(obs_extra)
            return {
                "devices": [
                    {
                        "id": "IED-TEST",
                        "segment": "test-lan",
                        "role": "Koruma IED",
                        "mac": mac,
                        "declared_protocols": ["GOOSE"],
                    }
                ],
                "observations": [obs],
            }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            must_remain_observation_cases = {
                "bare_ethertype": {},
                "unsupported_long_form_ber": {
                    "frame_hex": build_goose_frame_hex(
                        src_mac=mac,
                        long_form_wrapper_len=True,
                    )
                },
                "unsupported_vlan_tagged": {
                    "ethertype": ETHERTYPE_VLAN,
                    "frame_hex": build_goose_frame_hex(
                        src_mac=mac,
                        vlan_tci=0x0001,
                    ),
                },
            }

            for label, extra in must_remain_observation_cases.items():
                with self.subTest(case=label):
                    fixture = self._write_temp_fixture(tmp_dir, f"{label}.json", make_payload(extra))
                    proc = self._run_cli(fixture)
                    report = self._parse_ok_output(proc)
                    dev = report["devices"][0]
                    self.assertEqual(len(dev["observed_traffic"]), 1)
                    self.assertEqual(dev["verified_protocols"], [])
                    if "frame_hex" in extra:
                        self.assertNotIn(extra["frame_hex"].lower(), proc.stdout.decode("utf-8").lower())

            valid_frame = build_goose_frame_hex(src_mac=mac)
            missing_stnum_fields = [item for item in _default_apdu_fields() if item[0] != 0x85]

            invalid_cases = {
                "invalid_hex": {"frame_hex": "zzzz"},
                "conflicting_src_mac": {"frame_hex": build_goose_frame_hex(src_mac=other_mac)},
                "vlan_frame_with_goose_ethertype": {
                    "frame_hex": build_goose_frame_hex(src_mac=mac, vlan_tci=0x0001)
                },
                "truncated_frame": {"frame_hex": valid_frame[:-4]},
                "inconsistent_header_length": {
                    "frame_hex": build_goose_frame_hex(src_mac=mac, declared_length_override=20)
                },
                "wrong_apdu_wrapper_tag": {
                    "frame_hex": build_goose_frame_hex(src_mac=mac, wrapper_tag=0x60)
                },
                "missing_mandatory_tag": {
                    "frame_hex": build_goose_frame_hex(src_mac=mac, apdu_fields=missing_stnum_fields)
                },
                "num_entries_mismatch": {
                    "frame_hex": build_goose_frame_hex(
                        src_mac=mac,
                        apdu_fields=_default_apdu_fields(num_entries=b"\x02"),
                    )
                },
                "empty_gocb_ref": {
                    "frame_hex": build_goose_frame_hex(
                        src_mac=mac,
                        apdu_fields=_default_apdu_fields(gocb_ref=b""),
                    )
                },
                "invalid_time_length": {
                    "frame_hex": build_goose_frame_hex(
                        src_mac=mac,
                        apdu_fields=_default_apdu_fields(utc_time=b"\x01\x02\x03\x04"),
                    )
                },
                "invalid_boolean_length": {
                    "frame_hex": build_goose_frame_hex(
                        src_mac=mac,
                        apdu_fields=_default_apdu_fields(simulation=b"\x00\x00"),
                    )
                },
                "negative_integer_field": {
                    "frame_hex": build_goose_frame_hex(
                        src_mac=mac,
                        apdu_fields=_default_apdu_fields(st_num=b"\xff"),
                    )
                },
            }

            for label, extra in invalid_cases.items():
                with self.subTest(case=label):
                    fixture = self._write_temp_fixture(tmp_dir, f"{label}.json", make_payload(extra))
                    proc = self._run_cli(fixture)
                    self.assertIn(
                        proc.returncode,
                        (0, 2),
                        f"Case {label} crashed with unexpected returncode {proc.returncode}: "
                        f"{proc.stderr.decode('utf-8', errors='replace')}",
                    )
                    if proc.returncode == 0:
                        report = self._parse_ok_output(proc)
                        self.assertEqual(report["devices"][0]["verified_protocols"], [])
                        self.assertNotIn(extra["frame_hex"].lower(), proc.stdout.decode("utf-8").lower())
                    else:
                        self.assertTrue(proc.stderr.decode("utf-8", errors="replace").strip())
                        self.assertNotIn(b'"GOOSE"', proc.stdout)
                        self.assertNotIn(extra["frame_hex"].lower().encode("ascii"), proc.stdout.lower())

    def test_inconsistent_observation_key_reuse_returns_exit_code_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = self._write_temp_fixture(
                Path(tmp),
                "inconsistent-key.json",
                {
                    "devices": [
                        {
                            "id": "D-ERR",
                            "segment": "err-lan",
                            "role": "Koruma IED",
                            "ip": "192.0.2.77",
                            "declared_protocols": [],
                        }
                    ],
                    "observations": [
                        {
                            "segment": "err-lan",
                            "source": "atomics",
                            "reference": "dup-key-1",
                            "ip": "192.0.2.77",
                            "kind": "port",
                            "port": 102,
                            "label": "S7",
                        },
                        {
                            "segment": "err-lan",
                            "source": "atomics",
                            "reference": "dup-key-1",
                            "ip": "192.0.2.77",
                            "kind": "port",
                            "port": 502,
                            "label": "Modbus",
                        },
                    ],
                },
            )
            proc = self._run_cli(fixture)
            self.assertEqual(proc.returncode, 2)
            self.assertTrue(proc.stderr.decode("utf-8", errors="replace").strip())


if __name__ == "__main__":
    unittest.main()
