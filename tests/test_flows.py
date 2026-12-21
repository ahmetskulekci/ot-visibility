import json
import unittest

from ot_visibility.analysis import analyze_sources

from test_fixtures import load


DEVICE = {
    "id": "relay",
    "segment": "station",
    "role": "relay",
    "declared_protocols": ["GOOSE"],
    "ip": "192.0.2.10",
    "mac": "02:00:00:00:00:10",
}


def flow(reference, **fields):
    return {
        "segment": "station",
        "source": "pcap",
        "reference": reference,
        "kind": "flow",
        "ip": DEVICE["ip"],
        "peer_ip": "192.0.2.20",
        "transport": "tcp",
        "local_port": 12345,
        "peer_port": 102,
        **fields,
    }


def report(*observations, devices=(DEVICE,)):
    fixture = {"devices": list(devices), "observations": list(observations)}
    return analyze_sources([("synthetic", fixture)])


class ObservedFlowTests(unittest.TestCase):
    def test_shared_capture_groups_evidence_and_keeps_service_hints_separate(self):
        observations = [
            flow("a", capture_id="station", timestamp=4.5),
            flow("b", capture_id="station"),
            flow("a", source="zeek", capture_id="station", timestamp=0, service="mms"),
            flow("b", source="zeek", capture_id="station", service="GOOSE", flow_id="conn1"),
            flow("c", source="zeek", capture_id="station", service="mms", flow_id="conn2"),
            flow("d", source="zeek", capture_id="station", service="-"),
            flow("e", source="zeek", capture_id="station", service=""),
        ]
        output = report(*observations)
        self.assertEqual(output["schema_version"], 1)
        row, = output["devices"]
        self.assertEqual(row["observed_traffic"], observations)
        self.assertEqual(row["verified_protocols"], [])
        self.assertEqual(row["observed_flows"], [{
            "ip": "192.0.2.10",
            "peer_ip": "192.0.2.20",
            "transport": "tcp",
            "local_port": 12345,
            "peer_port": 102,
            "sources": ["pcap", "zeek"],
            "capture_id": "station",
            "first_seen": 0,
            "last_seen": 4.5,
            "service_hints": ["GOOSE", "mms"],
            "evidence": [
                {field: observation[field] for field in ("source", "reference", "capture_id")}
                for observation in observations
            ],
        }])

    def test_distinct_capture_ids_and_absent_ids_have_separate_groups(self):
        row, = report(
            flow("a", capture_id="pcap", timestamp=2),
            flow("a", capture_id="second", timestamp=3),
            flow("a"),
            flow("b"),
            flow("a", source="zeek"),
        )["devices"]
        pcap, zeek, explicit_pcap, second = row["observed_flows"]
        self.assertEqual(pcap["sources"], ["pcap"])
        self.assertEqual(pcap["service_hints"], [])
        self.assertEqual(pcap["evidence"], [
            {"source": "pcap", "reference": "a"},
            {"source": "pcap", "reference": "b"},
        ])
        self.assertEqual(zeek["sources"], ["zeek"])
        self.assertEqual(zeek["evidence"], [{"source": "zeek", "reference": "a"}])
        for group in (pcap, zeek):
            for field in ("capture_id", "first_seen", "last_seen"):
                self.assertNotIn(field, group)
        for group, capture_id, timestamp in ((explicit_pcap, "pcap", 2), (second, "second", 3)):
            self.assertEqual(group["capture_id"], capture_id)
            self.assertEqual(group["evidence"], [
                {"source": "pcap", "reference": "a", "capture_id": capture_id},
            ])
            self.assertEqual((group["first_seen"], group["last_seen"]), (timestamp, timestamp))

    def test_ipv6_spelling_is_canonicalized_and_output_is_deterministic(self):
        local_ip = "2001:db8::1"
        peer_ip = "2001:db8::a"
        observations = [
            flow("z", ip=local_ip, peer_ip=peer_ip, capture_id="shared"),
            flow("a", source="zeek", ip="2001:0DB8:0:0::0001", peer_ip="2001:DB8::000A",
                 capture_id="shared"),
            flow("b", ip=local_ip, peer_ip=peer_ip, peer_port=103),
        ]
        sources = [
            ("devices", {"devices": [dict(DEVICE, ip=local_ip)], "observations": []}),
            *[(row["reference"], {"devices": [], "observations": [row]}) for row in observations],
        ]
        output = analyze_sources(sources)
        self.assertEqual(json.dumps(output), json.dumps(analyze_sources(reversed(sources))))
        self.assertEqual(json.dumps(output), json.dumps(analyze_sources(sources + sources)))
        row, = output["devices"]
        shared, other = row["observed_flows"]
        self.assertEqual((shared["ip"], shared["peer_ip"]), (local_ip, peer_ip))
        self.assertEqual(shared["sources"], ["pcap", "zeek"])
        self.assertEqual(other["peer_port"], 103)
        self.assertIn(observations[1], row["observed_traffic"])

    def test_each_directional_endpoint_field_distinguishes_flows(self):
        changes = (
            {"ip": "192.0.2.11"},
            {"peer_ip": "192.0.2.21"},
            {"transport": "udp"},
            {"local_port": 102, "peer_port": 12345},
            {"local_port": 12346},
            {"peer_port": 103},
        )
        mac_only_device = {field: value for field, value in DEVICE.items() if field != "ip"}
        local = flow("base", mac=DEVICE["mac"])
        for fields in changes:
            with self.subTest(fields=fields):
                row, = report(
                    local, flow("different", mac=DEVICE["mac"], **fields),
                    devices=(mac_only_device,),
                )["devices"]
                self.assertEqual(len(row["observed_flows"]), 2)

    def test_each_device_keeps_its_own_directional_endpoint(self):
        peer = dict(DEVICE, id="peer", ip="192.0.2.20", mac="02:00:00:00:00:20")
        idle = dict(DEVICE, id="idle", ip="192.0.2.30", mac="02:00:00:00:00:30")
        outgoing = flow("outgoing", capture_id="shared")
        incoming = flow(
            "incoming", capture_id="shared", ip=outgoing["peer_ip"], peer_ip=outgoing["ip"],
            local_port=outgoing["peer_port"], peer_port=outgoing["local_port"],
        )
        output = report(outgoing, incoming, devices=(DEVICE, peer, idle))
        rows = {row["id"]: row for row in output["devices"]}
        self.assertNotIn("observed_flows", rows["idle"])
        for device, observation in ((DEVICE, outgoing), (peer, incoming)):
            with self.subTest(device=device["id"]):
                observed, = rows[device["id"]]["observed_flows"]
                endpoint_fields = ("ip", "peer_ip", "transport", "local_port", "peer_port")
                self.assertEqual(
                    [observed[field] for field in endpoint_fields],
                    [observation[field] for field in endpoint_fields],
                )
                self.assertEqual(observed["evidence"], [{
                    "source": "pcap", "reference": observation["reference"], "capture_id": "shared",
                }])

    def test_mac_only_flow_preserves_missing_local_ip(self):
        mac_only = flow("mac-only", mac=DEVICE["mac"])
        del mac_only["ip"]
        row, = report(mac_only, flow("with-ip"))["devices"]
        without_ip, with_ip = row["observed_flows"]
        self.assertIsNone(without_ip["ip"])
        self.assertEqual(with_ip["ip"], DEVICE["ip"])
        self.assertEqual(row["observed_traffic"][0], mac_only)

    def test_verified_goose_keeps_only_frame_evidence_when_a_flow_has_the_same_label(self):
        fixture = load("d03.json")
        device, = fixture["devices"]
        baseline, = analyze_sources([("d03", fixture)])["devices"]
        observation = flow(
            "labeled-flow", source="zeek", segment=device["segment"], ip=device["ip"],
            service="GOOSE",
        )
        row, = report(*fixture["observations"], observation, devices=(device,))["devices"]

        self.assertTrue(baseline["verified_protocols"])
        self.assertEqual(row["verified_protocols"], baseline["verified_protocols"])
        summarized, = row["observed_flows"]
        self.assertEqual(summarized["service_hints"], ["GOOSE"])
        self.assertEqual(summarized["evidence"], [{"source": "zeek", "reference": "labeled-flow"}])

    def test_unmatched_flow_and_matched_non_flow_keep_their_output(self):
        unmatched = flow("unmatched", ip="192.0.2.99")
        port = {
            "segment": "station", "source": "atomics", "reference": "port",
            "kind": "port", "ip": DEVICE["ip"], "port": 102, "label": "MMS",
        }
        output = report(unmatched, port)
        self.assertEqual(output["unmatched_observations"], [unmatched])
        row, = output["devices"]
        self.assertEqual(row["observed_traffic"], [port])
        self.assertNotIn("observed_flows", row)
