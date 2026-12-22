import importlib.util
from pathlib import Path
from tempfile import NamedTemporaryFile
from textwrap import dedent
import traceback
import unittest

from ot_visibility.analysis import InputError


@unittest.skipUnless(importlib.util.find_spec("yaml"), "install the compose extra")
class ComposeTests(unittest.TestCase):
    def load(self, source):
        from ot_visibility.compose import load_compose

        with NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml") as fixture:
            fixture.write(dedent(source).lstrip("\n"))
            fixture.flush()
            path = Path(fixture.name)
            path.chmod(0o400)
            return load_compose(path)

    def test_inline_network_map_and_allowlisted_metadata(self):
        result = self.load("""
            include: [missing-compose.yaml]
            services:
              ied:
                networks: {station: {ipv4_address: 192.0.2.5}}
                x-ot-visibility: {role: protection, protocols: [GOOSE, MMS], extra: ignored}
                environment: {TOKEN: synthetic-secret}
                secrets: [synthetic-secret]
                volumes: [./ignored:/var/ignored]
                image: synthetic-image
                extends: {file: missing-base.yaml, service: base}
              modbus-gateway:
                networks: {station: {ipv4_address: 192.0.2.6}}
                image: modbus
                ports: ["502:502"]
            networks:
              station: {name: physical-name}
              reserve: {external: true, name: physical-reserve}
            secrets:
              synthetic-secret: {file: missing-secret.yaml}
        """)
        self.assertEqual(result, {
            "devices": [
                {
                    "id": "ied", "segment": "station", "ip": "192.0.2.5",
                    "role": "protection", "declared_protocols": ["GOOSE", "MMS"],
                },
                {
                    "id": "modbus-gateway", "segment": "station", "ip": "192.0.2.6",
                    "role": "unknown", "declared_protocols": [],
                },
            ],
            "unaddressed": [],
            "segments": ["reserve", "station"],
        })

    def test_network_lists_null_settings_and_default(self):
        result = self.load("""
            services:
              list:
                networks: [west, east]
                mac_address: 02:00:00:00:00:05
              implicit:
                mac_address: 02:00:00:00:00:06
              null-map:
                networks: {west: null}
                mac_address: 02:00:00:00:00:07
              empty-list:
                networks: []
              single-list:
                networks: [east]
                mac_address: 10:20:30:40:50:10
            networks: {unused: null}
        """)
        self.assertEqual(result["segments"], ["default", "east", "unused", "west"])
        self.assertEqual(
            [(row["id"], row["segment"], row["mac"]) for row in result["devices"]],
            [
                ("implicit", "default", "02:00:00:00:00:06"),
                ("null-map", "west", "02:00:00:00:00:07"),
                ("single-list", "east", "10:20:30:40:50:10"),
            ],
        )
        self.assertEqual(result["unaddressed"], [
            {"id": "empty-list", "segment": "default", "reason": "no usable static IP or MAC address"},
            {"id": "list", "segment": "east", "reason": "no usable static IP or MAC address"},
            {"id": "list", "segment": "west", "reason": "no usable static IP or MAC address"},
        ])

    def test_dual_stack_and_attachment_mac_precedence(self):
        result = self.load("""
            services:
              dual:
                mac_address: 02:00:00:00:00:01
                networks:
                  west:
                    ipv4_address: 192.0.2.9
                    ipv6_address: 2001:db8::9
                    mac_address: 02:00:00:00:00:09
              multi:
                mac_address: 02:00:00:00:00:02
                networks:
                  west: {ipv4_address: 192.0.2.10}
                  east:
                    ipv4_address: ${IPV4:-192.0.2.10}
                    ipv6_address: 2001:db8::10
                    mac_address: 02:00:00:00:00:10
              fallback:
                mac_address: 02:00:00:00:00:03
                networks: {west: {mac_address: "$NETWORK_MAC"}}
        """)
        dual, fallback, east, west = result["devices"]
        self.assertEqual((dual["ip"], dual["ipv6"], dual["mac"]), (
            "192.0.2.9", "2001:db8::9", "02:00:00:00:00:09",
        ))
        self.assertEqual(fallback["mac"], "02:00:00:00:00:03")
        self.assertEqual((east["ip"], east["mac"]), ("2001:db8::10", "02:00:00:00:00:10"))
        self.assertEqual(west["ip"], "192.0.2.10")
        self.assertNotIn("mac", west)
        self.assertEqual(result["unaddressed"], [])

    def test_unresolved_addresses_and_network_mode_keep_service_records(self):
        result = self.load("""
            services:
              shared: {network_mode: "service:unknown", mac_address: "02:00:00:00:00:11"}
              detached: {network_mode: none}
              host: {network_mode: host}
              templated:
                networks:
                  station:
                    ipv4_address: ${ADDRESS:-192.0.2.5}
                    ipv6_address: fe80::5%${INTERFACE}
                    mac_address: $MAC_ADDRESS
        """)
        self.assertEqual(result, {
            "devices": [],
            "unaddressed": [
                {"id": "detached", "segment": None, "reason": "network_mode has no mapped segment"},
                {"id": "host", "segment": None, "reason": "network_mode has no mapped segment"},
                {"id": "shared", "segment": None, "reason": "network_mode has no mapped segment"},
                {"id": "templated", "segment": "station", "reason": "no usable static IP or MAC address"},
            ],
            "segments": ["station"],
        })

    def test_yaml_error_only_reports_location_and_safe_message(self):
        with self.assertRaises(InputError) as error:
            self.load("""
                services:
                  ied:
                    environment: {TOKEN: [synthetic-secret, }
            """)
        self.assertRegex(str(error.exception), r":3:45: invalid Compose YAML$")
        trace = "".join(traceback.format_exception(error.exception))
        self.assertNotIn("synthetic-secret", trace)
        self.assertNotIn("TOKEN", trace)

    def test_unsafe_yaml_tag_and_invalid_shapes_raise_input_error(self):
        for source in (
            "services: !!python/tuple [ied]",
            "services: {ied: {networks: [null]}}",
            "services: {ied: {networks: {station: []}}}",
            "services: {ied: {x-ot-visibility: {protocols: GOOSE}}}",
        ):
            with self.subTest(source=source), self.assertRaises(InputError):
                self.load(source)

    def test_malformed_explicit_scalar_tag_redacts_its_value(self):
        with self.assertRaises(InputError) as error:
            self.load("services: {ied: {environment: {TOKEN: !!bool synthetic-secret}}}")
        self.assertTrue(str(error.exception).endswith(": invalid Compose YAML"))
        self.assertNotIn("synthetic-secret", "".join(traceback.format_exception(error.exception)))
