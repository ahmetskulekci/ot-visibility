# OT Visibility

Offline Python CLI that separates declared topology, observed traffic, and protocol verification. This first slice uses local, synthetic JSON fixtures. It performs no live discovery and does not read Compose, PCAP or Zeek files directly.

Run the fixture suite:

```sh
python3 -m ot_visibility analyze fixtures/d03.json fixtures/hes-ied.json fixtures/e02.json
python3 -m unittest discover -s tests -v
```

## Fixture contract

Each UTF-8 input is an object with `devices` and `observations` arrays. A device declaration has `id`, `segment`, `role`, optional `ip` and `mac`, and `declared_protocols` (an array of strings). Each declaration supplies at least one address. The initial fixtures each declare one device.

Each observation has `segment`, `source`, `reference`, optional `ip` and `mac` (at least one), and `kind`:

- `port` takes integer `port` and string `label`. An external label is a hint, including an AtomICS S7 label for TCP 102.
- `arp` carries the observed IP/MAC pair. It establishes visibility, without application protocol verification.
- `ethernet` takes integer `ethertype` and optional `frame_hex` containing the complete raw Ethernet frame. A frame may be missing. The PoC accepts canonical, untagged Ethernet GOOSE frames for verification. It checks that the source MAC and EtherType agree with the observation, then validates the GOOSE APDU.
  
For GOOSE verification, check the fixed header's declared length and the BER APDU. Require the single application wrapper tag 0x61 and its ordered mandatory fields 0x80, 0x81, 0x82, 0x84 through 0x8a and 0xab. Allow optional goID 0x83. Mandatory reference fields are nonempty, time is eight bytes, booleans are one byte, integer fields are nonempty and nonnegative. The number of complete BER elements inside allData (0xab) must match numDatSetEntries. Reject invalid hex, malformed/truncated or inconsistent lengths and frames whose source MAC conflicts. The first slice supports definite short-form BER lengths and no VLAN tags; unsupported frames remain observations. Count every distinct observation by `(segment, source, reference)`; exact replay does not add another observation or another proof and inconsistent reuse of that key is an input error. Two distinct frame references remain distinct.

Device matching is exact and segment-scoped. Match using the observed MAC and/or IP, based on compatible declarations. If identifiers point to different devices, attribution is ambiguous. Observations with no unique attribution are retained under `unmatched_observations`. Reusing an IP in two segments is valid. No declared role or IP is inferred from an external label.

## Output

`python3 -m ot_visibility analyze FILE [FILE ...]` prints stable UTF-8 JSON to stdout. Identical input given in another file order or repeated produces the same bytes. Exit status 2 and a helpful stderr message indicate invalid input. No sockets, external processes or input mutation.

The root object contains `schema_version` (integer 1), `devices` and `unmatched_observations`. Each device row has `id`, `segment`, `expected_role`, `declared_protocols`, `observed_traffic` and `verified_protocols`. Keep the original evidence kind, source, reference, port/label or EtherType in observed rows. Each verified protocol object has `protocol` (use `GOOSE`) and `evidence` (a list of objects with `source` and `reference`). Emit no S7 or MMS verification based on a declaration, port, label or bare EtherType. Never print input packet bytes in the output.
