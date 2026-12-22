import struct
import sys
import unittest

from ot_visibility.goose import verifies_goose


_GOOSE_ETHERTYPE = 0x88B8
_VLAN_ETHERTYPE = 0x8100
_SOURCE = bytes.fromhex("020000000001")
_OTHER_SOURCE = bytes.fromhex("020000000003")
_DESTINATION = bytes.fromhex("020000000002")


def _ber_length(length):
    if length < 0x80:
        return bytes((length,))
    if length <= 0xFF:
        return bytes((0x81, length))
    if length <= 0xFFFF:
        return bytes((0x82,)) + struct.pack(">H", length)
    raise ValueError(f"length out of 16-bit range: {length}")


def _tlv(tag, value, raw_length=None):
    length_bytes = _ber_length(len(value)) if raw_length is None else raw_length
    return bytes((tag,)) + length_bytes + value


def _apdu(
    *,
    gocb_ref=b"IED1/LLN0$GO$gcb01",
    dat_set=b"IED1/LLN0$DS01",
    go_id=None,
    entries=(),
    num_entries=None,
    raw_all_data=None,
    raw_fields=None,
    raw_apdu_length=None,
):
    if raw_all_data is None:
        all_data_tlv = _tlv(0xAB, b"".join(entries))
    else:
        all_data_tlv = raw_all_data

    entry_count = len(entries) if num_entries is None else num_entries
    entry_count_bytes = entry_count.to_bytes(max(1, (entry_count.bit_length() + 8) // 8), "big")

    fields = [
        _tlv(0x80, gocb_ref),
        _tlv(0x81, b"\x01"),
        _tlv(0x82, dat_set),
    ]
    if go_id is not None:
        fields.append(_tlv(0x83, go_id))
    fields.extend([
        _tlv(0x84, b"\x00" * 8),
        _tlv(0x85, b"\x01"),
        _tlv(0x86, b"\x00"),
        _tlv(0x87, b"\x00"),
        _tlv(0x88, b"\x01"),
        _tlv(0x89, b"\x00"),
        _tlv(0x8A, entry_count_bytes),
        all_data_tlv,
    ])
    if raw_fields is not None:
        fields = raw_fields

    body = b"".join(fields)
    return _tlv(0x61, body, raw_length=raw_apdu_length)


def _frame(
    apdu,
    *,
    source=_SOURCE,
    destination=_DESTINATION,
    ethertype=_GOOSE_ETHERTYPE,
    vlan_tci=None,
    second_vlan_tci=None,
    goose_length=None,
):
    header_length = (8 + len(apdu)) if goose_length is None else goose_length
    goose_pdu = struct.pack(">HHI", 0x0001, header_length, 0) + apdu
    header = destination + source
    if vlan_tci is not None:
        header += struct.pack(">HH", _VLAN_ETHERTYPE, vlan_tci)
    if second_vlan_tci is not None:
        header += struct.pack(">HH", _VLAN_ETHERTYPE, second_vlan_tci)
    header += struct.pack(">H", ethertype)
    return (header + goose_pdu).hex()


class GooseBerValidatorTests(unittest.TestCase):
    def test_valid_short_form_boundary_127_untagged_and_vlan(self):
        # Craft a 127-byte APDU body to verify exact short-form upper boundary.
        base_apdu = _apdu(gocb_ref=b"A", dat_set=b"B")
        base_body_len = len(base_apdu) - 2
        pad_len = 127 - base_body_len
        apdu = _apdu(gocb_ref=b"A" * (1 + pad_len), dat_set=b"B")
        self.assertEqual(apdu[0], 0x61)
        self.assertEqual(apdu[1], 0x7F)
        self.assertEqual(len(apdu), 129)

        self.assertTrue(verifies_goose(_frame(apdu), _SOURCE, _GOOSE_ETHERTYPE))
        self.assertTrue(verifies_goose(_frame(apdu, vlan_tci=0x0007), _SOURCE, _GOOSE_ETHERTYPE))

    def test_valid_0x81_apdu_and_nested_fields_untagged_and_vlan(self):
        # 128-byte (0x81 0x80) and 255-byte (0x81 0xFF) APDU bodies, plus 0x81 nested field.
        nested_0x81 = _tlv(0xA2, _tlv(0x84, b"\x01" * 128))
        self.assertEqual(nested_0x81[1:3], b"\x81\x83")

        apdu_0x81_nested = _apdu(go_id=b"go-0x81", entries=[nested_0x81])
        self.assertEqual(apdu_0x81_nested[1], 0x81)

        base_apdu = _apdu(gocb_ref=b"A", dat_set=b"B")
        base_body_len = len(base_apdu) - 2
        apdu_128 = _apdu(gocb_ref=b"A" * (1 + (128 - base_body_len)), dat_set=b"B")
        self.assertEqual(apdu_128[1:3], b"\x81\x80")

        apdu_255 = _apdu(gocb_ref=b"A" * (255 - base_body_len), dat_set=b"B")
        self.assertEqual(apdu_255[1:3], b"\x81\xff")

        for name, apdu in (
            ("apdu_128", apdu_128),
            ("apdu_255", apdu_255),
            ("nested_0x81", apdu_0x81_nested),
        ):
            with self.subTest(case=name):
                self.assertTrue(verifies_goose(_frame(apdu), _SOURCE, _GOOSE_ETHERTYPE))
                self.assertTrue(verifies_goose(_frame(apdu, vlan_tci=0x002A), _SOURCE, _GOOSE_ETHERTYPE))

    def test_valid_0x82_apdu_and_nested_fields_untagged_and_vlan(self):
        # Exact 256-byte APDU body (0x82 0x01 0x00) and larger nested 0x82 structure.
        base_apdu = _apdu(gocb_ref=b"A", dat_set=b"B")
        base_body_len = len(base_apdu) - 2
        apdu_256 = _apdu(gocb_ref=b"A" * (256 - base_body_len), dat_set=b"B")
        self.assertEqual(apdu_256[1:4], b"\x82\x01\x00")

        inner_primitive = _tlv(0x84, b"\x02" * 260)
        nested_0x82 = _tlv(0xA2, _tlv(0x83, b"\x01") + inner_primitive)
        self.assertEqual(inner_primitive[1:4], b"\x82\x01\x04")
        self.assertEqual(nested_0x82[1], 0x82)

        apdu_nested_0x82 = _apdu(
            gocb_ref=b"R" * 130,
            dat_set=b"D" * 260,
            entries=[nested_0x82, _tlv(0x83, b"\x00")],
        )
        self.assertEqual(apdu_nested_0x82[1], 0x82)

        for name, apdu in (
            ("apdu_256", apdu_256),
            ("nested_0x82", apdu_nested_0x82),
        ):
            with self.subTest(case=name):
                self.assertTrue(verifies_goose(_frame(apdu), _SOURCE, _GOOSE_ETHERTYPE))
                self.assertTrue(verifies_goose(_frame(apdu, vlan_tci=0x0001), _SOURCE, _GOOSE_ETHERTYPE))

    def test_respects_outer_goose_16bit_frame_length(self):
        # Maximum valid 16-bit GOOSE PDU is 65535 bytes:
        # 8-byte GOOSE header + 4-byte APDU tag/0x82 length + 65523-byte APDU body.
        max_body_len = 65535 - 8 - 4
        fixed_without_entry = len(_apdu(gocb_ref=b"A", dat_set=b"B", num_entries=1)) - 2
        # allData uses 0x82 (2 extra length bytes over empty), entry uses 0x84 + 3-byte 0x82 length (4 bytes).
        entry_payload_len = max_body_len - (fixed_without_entry + 2 + 4)
        max_apdu = _apdu(gocb_ref=b"A", dat_set=b"B", entries=[_tlv(0x84, b"\x55" * entry_payload_len)])
        self.assertEqual(8 + len(max_apdu), 65535)
        self.assertTrue(verifies_goose(_frame(max_apdu), _SOURCE, _GOOSE_ETHERTYPE))
        self.assertTrue(verifies_goose(_frame(max_apdu, vlan_tci=0x0009), _SOURCE, _GOOSE_ETHERTYPE))

        # Exceeding 65535 bytes cannot match the 16-bit GOOSE length field.
        oversized_apdu = _apdu(gocb_ref=b"A", dat_set=b"B", entries=[_tlv(0x84, b"\x55" * (entry_payload_len + 1))])
        self.assertEqual(8 + len(oversized_apdu), 65536)
        self.assertFalse(verifies_goose(_frame(oversized_apdu, goose_length=65535), _SOURCE, _GOOSE_ETHERTYPE))
        self.assertFalse(verifies_goose(_frame(oversized_apdu, goose_length=0), _SOURCE, _GOOSE_ETHERTYPE))

        # Shorter or longer declared GOOSE header length than actual PDU bytes.
        valid_apdu = _apdu(entries=[_tlv(0x84, b"\x01" * 130)])
        self.assertFalse(verifies_goose(_frame(valid_apdu, goose_length=8 + len(valid_apdu) - 1), _SOURCE, _GOOSE_ETHERTYPE))
        self.assertFalse(verifies_goose(_frame(valid_apdu, goose_length=8 + len(valid_apdu) + 1), _SOURCE, _GOOSE_ETHERTYPE))

    def test_rejects_indefinite_reserved_nonminimal_and_unsupported_lengths(self):
        invalid_cases = {
            "indefinite_apdu": _apdu(raw_apdu_length=b"\x80") + b"\x00\x00",
            "reserved_0xff_apdu": _apdu(raw_apdu_length=b"\xff"),
            "nonminimal_0x81_short_apdu": _apdu(raw_apdu_length=bytes((0x81, len(_apdu()) - 2))),
            "nonminimal_0x82_leading_zero_short_apdu": _apdu(raw_apdu_length=bytes((0x82, 0x00, len(_apdu()) - 2))),
            "nonminimal_0x82_leading_zero_0x81_apdu": _apdu(
                gocb_ref=b"A" * 140,
                raw_apdu_length=bytes((0x82, 0x00, len(_apdu(gocb_ref=b"A" * 140)) - 3)),
            ),
            "unsupported_0x83_apdu": _apdu(
                gocb_ref=b"A" * 260,
                raw_apdu_length=b"\x83\x00" + struct.pack(">H", len(_apdu(gocb_ref=b"A" * 260)) - 4),
            ),
            "unsupported_0x84_apdu": _apdu(raw_apdu_length=b"\x84\x00\x00\x00\x20"),
            "nonminimal_0x81_0x00_allData": _apdu(raw_all_data=b"\xab\x81\x00"),
            "nonminimal_0x81_0x7f_field": _apdu(
                entries=[_tlv(0x84, b"\x01" * 127, raw_length=b"\x81\x7f")],
            ),
            "nonminimal_0x82_0x00_0x00_nested": _apdu(
                entries=[_tlv(0xA2, _tlv(0x84, b"", raw_length=b"\x82\x00\x00"))],
            ),
            "nonminimal_0x82_0x00_0x7f_nested": _apdu(
                entries=[_tlv(0xA2, _tlv(0x84, b"\x01" * 127, raw_length=b"\x82\x00\x7f"))],
            ),
            "nonminimal_0x82_0x00_0x80_nested": _apdu(
                entries=[_tlv(0xA2, _tlv(0x84, b"\x01" * 128, raw_length=b"\x82\x00\x80"))],
            ),
            "nonminimal_0x82_0x00_0xff_nested": _apdu(
                entries=[_tlv(0xA2, _tlv(0x84, b"\x01" * 255, raw_length=b"\x82\x00\xff"))],
            ),
            "indefinite_nested": _apdu(
                entries=[_tlv(0xA2, b"\x84\x80\x01\x00\x00")],
            ),
            "reserved_0xff_nested": _apdu(
                entries=[_tlv(0xA2, b"\x84\xff\x01")],
            ),
            "unsupported_0x83_nested": _apdu(
                entries=[_tlv(0xA2, _tlv(0x84, b"\x01" * 260, raw_length=b"\x83\x00\x01\x04"))],
            ),
            "unsupported_0xfe_nested": _apdu(
                entries=[_tlv(0xA2, b"\x84\xfe\x01")],
            ),
        }
        for name, apdu in invalid_cases.items():
            with self.subTest(case=name):
                self.assertFalse(verifies_goose(_frame(apdu), _SOURCE, _GOOSE_ETHERTYPE))

    def test_rejects_truncated_lengths_values_and_parent_boundaries(self):
        valid_0x81 = _apdu(gocb_ref=b"A" * 130)
        valid_0x82 = _apdu(gocb_ref=b"A" * 260)

        truncated_cases = {
            "truncated_0x81_apdu_value": valid_0x81[:-1],
            "truncated_0x82_apdu_value": valid_0x82[:-1],
            "trailing_byte_after_apdu": valid_0x81 + b"\x00",
            "truncated_0x81_length_octet_in_allData": _apdu(
                raw_all_data=b"\xab\x02\x84\x81",
                num_entries=1,
            ),
            "truncated_0x82_length_first_octet_in_allData": _apdu(
                raw_all_data=b"\xab\x02\x84\x82",
                num_entries=1,
            ),
            "truncated_0x82_length_second_octet_in_allData": _apdu(
                raw_all_data=b"\xab\x03\x84\x82\x01",
                num_entries=1,
            ),
            "truncated_0x81_value_in_allData": _apdu(
                raw_all_data=_tlv(0xAB, b"\x84\x81\x80" + b"\x01" * 127),
                num_entries=1,
            ),
            "truncated_0x82_value_in_allData": _apdu(
                raw_all_data=_tlv(0xAB, b"\x84\x82\x01\x00" + b"\x01" * 255),
                num_entries=1,
            ),
            "nested_child_overflows_parent_with_sibling_following": _apdu(
                entries=[
                    _tlv(0xA2, b"\x84\x05\x01\x02"),
                    _tlv(0x83, b"\x01\x02\x03\x04"),
                ],
            ),
            "nested_0x81_child_overflows_parent_with_sibling_following": _apdu(
                entries=[
                    _tlv(0xA2, b"\x84\x81\x80" + b"\x01" * 127),
                    _tlv(0x83, b"\x01" * 10),
                ],
            ),
            "nested_0x82_length_truncated_by_parent_boundary": _apdu(
                entries=[
                    _tlv(0xA2, b"\x84\x82\x01"),
                    _tlv(0x83, b"\x00" * 300),
                ],
            ),
            "nested_reserved_tag_inside_long_constructed": _apdu(
                entries=[_tlv(0xA2, _tlv(0x84, b"\x01" * 130) + b"\x00\x00")],
            ),
        }
        for name, apdu in truncated_cases.items():
            with self.subTest(case=name):
                self.assertFalse(verifies_goose(_frame(apdu), _SOURCE, _GOOSE_ETHERTYPE))

    def test_deep_valid_and_malformed_nesting_without_recursion_error(self):
        depth = sys.getrecursionlimit() + 200

        valid_inner = _tlv(0x83, b"\x01")
        for _ in range(depth):
            valid_inner = _tlv(0xA2, valid_inner)
        deep_valid_apdu = _apdu(entries=[valid_inner])
        self.assertTrue(verifies_goose(_frame(deep_valid_apdu), _SOURCE, _GOOSE_ETHERTYPE))

        malformed_inner = b"\x84\x81\x01\x00"  # nonminimal 0x81 length for 1 byte
        for _ in range(depth):
            malformed_inner = _tlv(0xA2, malformed_inner)
        deep_malformed_apdu = _apdu(entries=[malformed_inner])
        self.assertFalse(verifies_goose(_frame(deep_malformed_apdu), _SOURCE, _GOOSE_ETHERTYPE))

    def test_existing_ethernet_vlan_source_mac_and_ethertype_controls(self):
        apdu = _apdu(entries=[_tlv(0xA2, _tlv(0x84, b"\x01" * 260))])

        self.assertTrue(verifies_goose(_frame(apdu), _SOURCE, _GOOSE_ETHERTYPE))
        self.assertTrue(verifies_goose(_frame(apdu, vlan_tci=0x0007), _SOURCE, _GOOSE_ETHERTYPE))
        self.assertFalse(verifies_goose(_frame(apdu, source=_OTHER_SOURCE), _SOURCE, _GOOSE_ETHERTYPE))
        self.assertFalse(verifies_goose(_frame(apdu, vlan_tci=0x0007, source=_OTHER_SOURCE), _SOURCE, _GOOSE_ETHERTYPE))
        self.assertFalse(verifies_goose(_frame(apdu, ethertype=0x88BA), _SOURCE, _GOOSE_ETHERTYPE))
        self.assertFalse(verifies_goose(_frame(apdu), _SOURCE, 0x88BA))
        self.assertFalse(verifies_goose(_frame(apdu, vlan_tci=0x0007, second_vlan_tci=0x0008), _SOURCE, _GOOSE_ETHERTYPE))
        self.assertFalse(verifies_goose(None, _SOURCE, _GOOSE_ETHERTYPE))
        self.assertFalse(verifies_goose(_frame(apdu), None, _GOOSE_ETHERTYPE))
        self.assertFalse(verifies_goose("not-hex", _SOURCE, _GOOSE_ETHERTYPE))


if __name__ == "__main__":
    unittest.main()
