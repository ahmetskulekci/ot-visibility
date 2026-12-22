# OT Visibility

Offline Python CLI that separates declared device topology, observed traffic, and protocol verification. Run the fixture analyzer with the Python standard library. The comparison command joins a saved Docker Compose topology with AtomICS, PCAP, and Zeek observations. Both commands read local files.

## Quickstart

Run the PoC from the repository with Python 3.12 or newer. The CLI uses the Python standard library.

```sh
python3 -m ot_visibility analyze fixtures/d03.json fixtures/hes-ied.json fixtures/e02.json
```

To install the `ot-visibility` command in a virtual environment:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/ot-visibility analyze fixtures/d03.json fixtures/hes-ied.json fixtures/e02.json
```

The command writes deterministic UTF-8 JSON to stdout and exits with status `0`. Invalid input exits with status `2` and writes a diagnostic message to stderr.

## Compare Compose with Saved Observations

```sh
.venv/bin/python -m pip install '.[compose]'
.venv/bin/ot-visibility compare \
  --compose path/to/compose.yaml \
  --atomics path/to/atomics_assets.json \
  --segment station
```

Set `--segment` to the logical Compose network represented by the observation files. The report lists matched topology entries, entries absent from those files, and entries on other networks. Services without a static IP or MAC appear under `unaddressed_topology`. A missing observation describes coverage of the input files.

AtomICS port labels, including a TCP 102 S7 label, remain observations. To work with a packet capture and its Zeek connection log:

```sh
.venv/bin/python -m pip install '.[compose,pcap]'
.venv/bin/ot-visibility compare \
  --compose path/to/compose.yaml \
  --pcap path/to/traffic.pcapng \
  --zeek path/to/conn.log \
  --segment station \
  --capture-id station-observation-01
```

Use `--capture-id` to label a PCAP and the Zeek log made from that capture. Each source keeps its evidence rows. Device reports also include a directional flow summary that combines matching PCAP and Zeek observations with the same capture ID. Repeat `--atomics`, `--pcap`, or `--zeek` to combine files from the same segment. When a source has multiple files, references remain scoped to each file. Use an explicit capture ID with at most one PCAP and one Zeek file. Zeek input is `conn.log` in JSON Lines format. The report preserves PCAP and Zeek as separate evidence sources even when Zeek processed the same capture. See the [adapter contract](docs/evidence.md#saved-observation-adapters) for input fields and Compose metadata.

## Synthetic Fixtures and Expected Output

These bundled fixtures are synthetic test inputs and are separate from any live Power Chain measurement.

| Fixture | Synthetic input | Expected attribution and verification |
| --- | --- | --- |
| `fixtures/d03.json` | Open TCP 102 with an external S7 label, a valid untagged GOOSE Ethernet frame, and a bare GOOSE EtherType (`0x88b8`) entry | Matched records appear in `observed_traffic`. Only the valid GOOSE frame emits `GOOSE` in `verified_protocols`. The TCP 102 S7 label and the bare EtherType entry remain observations. |
| `fixtures/hes-ied.json` | Synthetic untagged GOOSE Ethernet frame | Matched record appears in `observed_traffic` and emits `GOOSE` in `verified_protocols`. |
| `fixtures/e02.json` | ARP IP/MAC observation | Matched record appears in `observed_traffic` with `verified_protocols` empty. |

Expected JSON output structure:

```json
{
  "schema_version": 1,
  "devices": [
    {
      "id": "<device-id>",
      "segment": "<segment>",
      "expected_role": "<role>",
      "declared_protocols": ["<protocol>"],
      "observed_traffic": [
        {
          "segment": "<segment>",
          "source": "<source>",
          "reference": "<reference>",
          "kind": "port | arp | ethernet"
        }
      ],
      "verified_protocols": [
        {
          "protocol": "GOOSE",
          "evidence": [
            {
              "source": "<source>",
              "reference": "<reference>"
            }
          ]
        }
      ]
    }
  ],
  "unmatched_observations": []
}
```

- Each observed record also retains any observed `ip` or `mac` field plus its kind-specific fields (`port` and `label` for `port`, `ethertype` for `ethernet`). Raw `frame_hex` bytes are omitted from output.
- Across the three synthetic fixtures, `verified_protocols` records `GOOSE` only for validated untagged Ethernet GOOSE frames in `fixtures/d03.json` and `fixtures/hes-ied.json`. The TCP 102 external S7 label, bare EtherType record, and `fixtures/e02.json` ARP record stay in `observed_traffic`.

### Why a known IP can be unmatched

Save this synthetic input as `segment-mismatch.json`. The meter is declared in
`east`, but the observation of the same IP comes from `west`.

```json
{
  "devices": [
    {"id": "meter-7", "segment": "east", "role": "meter",
     "ip": "192.0.2.7", "declared_protocols": []}
  ],
  "observations": [
    {"segment": "west", "source": "fixture", "reference": "sample-1",
     "ip": "192.0.2.7", "kind": "port", "port": 102, "label": "example"}
  ]
}
```

```sh
ot-visibility analyze segment-mismatch.json
```

The analyzer matches addresses within a segment. The meter's traffic list
stays empty and the report keeps the single observation separately:

```json
{
  "devices": [
    {"id": "meter-7", "segment": "east", "observed_traffic": []}
  ],
  "unmatched_observations": [
    {"segment": "west", "reference": "sample-1", "ip": "192.0.2.7"}
  ]
}
```

This excerpt omits unrelated fields. Change only the observation's segment
to `east` and rerun the command to see it move into `observed_traffic`.

## Evidence Separation

The analyzer keeps three layers distinct in every report:

- **Declared topology** records device declarations (`id`, `segment`, `role` reported as `expected_role`, addresses, and `declared_protocols`) taken from input fixtures.
- **Observed traffic** records `port`, `arp`, and `ethernet` observations matched by exact, segment-scoped addresses. Unmatched or ambiguously attributed observations are kept in `unmatched_observations`. External labels (including an AtomICS S7 label for TCP 102) remain hints, ARP records IP/MAC visibility only, and bare EtherType records remain unverified.
- **Protocol verification** requires a matched `ethernet` observation containing a valid Ethernet GOOSE frame (`0x88b8`) that passes header and BER APDU validation. No S7 or MMS verification is emitted from declarations, ports, labels, or bare EtherType values.

See [docs/evidence.md](docs/evidence.md) for the complete fixture schema, matching rules, GOOSE verification rules, and output contract.

## Testing

```sh
# With the Compose extra installed, this includes adapter tests.
.venv/bin/python -m pip install '.[compose,pcap]'
.venv/bin/python -m unittest discover -s tests -v
```

## Current Scope

- Offline analysis of local fixtures, Compose, AtomICS Asset Register JSON, Ethernet PCAP/PCAPNG and Zeek JSON Lines.
- GOOSE verification supports untagged and singly 802.1Q-tagged Ethernet frames with minimal definite short-form and long-form BER lengths.
- No S7 or MMS protocol verification.
