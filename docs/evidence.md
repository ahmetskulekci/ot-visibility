# Evidence and Fixture Contract

This document defines the input schema, attribution rules, GOOSE frame verification checks, and output contract for the offline OT Visibility PoC. Synthetic JSON fixtures governed by this contract are distinct from any live Power Chain measurement.

## Input Format

`python3 -m ot_visibility analyze FILE [FILE ...]` reads one or more UTF-8 JSON files.

- Each file must decode to a top-level JSON object containing `devices` (array) and `observations` (array).
- Non-standard JSON constants (`NaN`, `Infinity`, `-Infinity`) and invalid Unicode strings are rejected with exit status `2`.
- Passing the same logical records in a different file order or repeating identical records produces identical stdout bytes.

## Device Declarations

Each element of `devices` is an object with the following fields:

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `id` | string | Yes | Unique within `segment`. |
| `segment` | string | Yes | Segment scope for key uniqueness and address matching. |
| `role` | string | Yes | Reported as `expected_role` in output. |
| `declared_protocols` | array of strings | Yes | Preserved verbatim in output. |
| `ip` | string | Conditional | Valid IPv4 or IPv6 address. |
| `mac` | string | Conditional | Valid 48-bit MAC address. |

Constraints:

- Every device declaration must supply at least one address (`ip` or `mac`).
- Accepted 48-bit MAC formats are colon-separated hex pairs, hyphen-separated hex pairs, dot-separated 4-hex groups, or 12 contiguous hex digits (case-insensitive).
- Device declarations are keyed by `(segment, id)`. Exact duplicate declarations are idempotent. Conflicting reuse of `(segment, id)` is an input error.
- Reusing the same IP address in two different segments is valid.
- The initial synthetic fixtures each declare one device.
- No declared role or IP address is inferred from an external label.

## Observations

Each element of `observations` is an object with the following common fields:

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `segment` | string | Yes | Segment scope for deduplication and matching. |
| `source` | string | Yes | Observation source identifier. |
| `reference` | string | Yes | Observation reference within `source`. |
| `kind` | string | Yes | One of `port`, `arp`, `asset`, or `ethernet`. |
| `ip` | string | Conditional | Valid IPv4 or IPv6 address. |
| `mac` | string | Conditional | Valid 48-bit MAC address. |

Common constraints:

- Every observation must supply at least one address (`ip` or `mac`).
- Distinct observations are counted by `(segment, source, reference)`. Exact replay does not add another observation or another verification proof. Inconsistent reuse of `(segment, source, reference)` is an input error. Two distinct frame references remain distinct observations.

Kind-specific fields and semantics:

- `port`: requires integer `port` (`0` to `65535`; booleans rejected) and string `label`. External labels are hints, including an AtomICS S7 label for TCP 102. `port` observations never verify an application protocol.
- `arp`: requires both `ip` and `mac`. Establishes visibility for the observed IP/MAC pair without application protocol verification.
- `asset`: records an inventory sighting. Optional fields are `hostname`, `vendor`, `first_seen`, and `last_seen` strings, plus `sources`, `services_protocols`, and `versioning` string arrays. It carries no protocol verification.
- `ethernet`: requires integer `ethertype` (`0` to `65535`; booleans rejected) and optional string `frame_hex` containing the complete raw Ethernet frame in hexadecimal. `frame_hex` may be omitted. Bare EtherType observations remain observations without protocol verification.

## Device Matching and Attribution

Attribution is exact and segment-scoped:

1. Observed `ip` and `mac` values are normalized (parsed IP object; 6-byte MAC value) and looked up only among devices declared in the same `segment`.
2. A declared device is compatible when at least one observed address matches a declared address on that device and every observed address either equals the device's declared value for that field or corresponds to a field omitted on the device declaration.
3. If an observation includes both `ip` and `mac`, and each address matches a non-empty set of devices with no overlap between the two sets, attribution is ambiguous and the observation is left unattributed.
4. An observation is attributed only when exactly one compatible declared device exists in that segment.
5. Observations with zero compatible devices or ambiguous attribution are retained under `unmatched_observations`.

## GOOSE Frame Verification

Protocol verification runs only on uniquely attributed `ethernet` observations where `ethertype` is `0x88b8` (`35000`), `mac` is present on the observation, and `frame_hex` is present.

### Ethernet and Fixed GOOSE Header

- Accepts canonical, untagged Ethernet GOOSE frames only (no VLAN tags).
- `frame_hex` must decode cleanly as hexadecimal bytes.
- Minimum frame size is 22 bytes: a 14-byte Ethernet header followed by an 8-byte GOOSE fixed header.
- The source MAC in the Ethernet header (bytes `6..11`) must match the observation's normalized `mac`.
- The EtherType in the Ethernet header (bytes `12..13`, big-endian) must match the observation's `ethertype` (`0x88b8`).
- The declared length in the GOOSE fixed header (bytes `2..3` of the GOOSE payload, big-endian) must equal the total length of the GOOSE payload (`len(frame) - 14`).

### BER APDU Validation

The APDU begins immediately after the 8-byte GOOSE fixed header:

- Definite short-form BER lengths only (`length < 128`). Long-form and indefinite BER lengths are unsupported.
- Reserved BER identifiers (`0x00`, `0x20`) and invalid, nonminimal, or incomplete high-tag numbers are rejected.
- The APDU must contain a single application wrapper TLV with tag `0x61` and no trailing bytes.
- Inside `0x61`, tags must be unique and appear in exact order:
  - Mandatory tags: `0x80`, `0x81`, `0x82`, `0x84`, `0x85`, `0x86`, `0x87`, `0x88`, `0x89`, `0x8a`, `0xab`.
  - Optional tag: `0x83` (`goID`), permitted only between `0x82` and `0x84`.
- Field value requirements:
  - Mandatory reference fields (`0x80`, `0x82`) must be nonempty.
  - Time (`0x84`) must be exactly 8 bytes.
  - Booleans (`0x87`, `0x89`) must be exactly 1 byte.
  - Integer fields (`0x81`, `0x85`, `0x86`, `0x88`, `0x8a`) must be nonempty and nonnegative (most significant bit of the first byte is `0`).
  - `allData` (`0xab`) must contain complete BER TLV elements (constructed tags with bit `0x20` set are validated recursively), and its top-level element count must equal `numDatSetEntries` (`0x8a`, big-endian).

### Rejection Behavior

Invalid hex, malformed or truncated frames, inconsistent header or BER lengths, conflicting source MACs, VLAN-tagged frames, and unsupported BER lengths fail verification silently and remain plain records in `observed_traffic`.

## Output Contract

- Stdout receives stable, indented UTF-8 JSON (`indent=2`, trailing newline).
- Exit status `2` and a descriptive stderr message indicate invalid input (I/O error, non-UTF-8 content, malformed JSON, schema violation, or conflicting duplicate key).
- Execution performs no sockets, no external processes, and no input mutation.

### Root Object

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | integer | Always `1`. |
| `devices` | array | Declared devices sorted by `(segment, id)`. |
| `unmatched_observations` | array | Unattributed observations sorted by `(segment, source, reference)`. |

### Device Row

Each entry in `devices` contains:

- `id`
- `segment`
- `expected_role` (from input device `role`)
- `declared_protocols`
- `observed_traffic` (sorted by `(segment, source, reference)`)
- `verified_protocols`

### Observed Traffic and Unmatched Rows

Each observation row retains:

- `segment`, `source`, `reference`, `kind`
- `ip` and `mac`, when present in the input observation
- `port` and `label` for `port` observations
- The allowlisted inventory metadata for `asset` observations, when present
- `ethertype` for `ethernet` observations

Input packet bytes (`frame_hex`) are never printed in the output.

### Verified Protocols

Each entry in `verified_protocols` contains:

- `protocol`: `"GOOSE"`
- `evidence`: array of objects with `source` and `reference`, ordered by `(segment, source, reference)`

No S7 or MMS verification is emitted from a device declaration, port number, external label, or bare EtherType.

## Scope Boundaries

- Operates offline on local, synthetic UTF-8 JSON fixtures.
- The fixture analyzer consumes normalized JSON. The comparison command supports saved Compose and AtomICS inputs.
- Supports untagged Ethernet GOOSE frames with definite short-form BER lengths only.
- Performs no S7 or MMS verification.

## Compose and AtomICS Adapters

`compare` reads one Compose YAML document and one AtomICS Asset Register JSON array. The required `--segment` argument is the Compose network name represented by the export. IP and MAC attribution always includes this network.

Compose supplies service names and network attachments. Static address records feed the matcher and appear in each comparison row as `topology_addresses`. Services without a concrete static address appear in `unaddressed_topology`. For dual-stack attachments the current model keeps IPv4 when both addresses are present. Compose environment values, volume configuration, and Docker runtime state are outside the import contract. The command reads the file as supplied, without Compose merge or variable interpolation.

To declare a device role and expected protocols, add optional service metadata:

```yaml
services:
  example-relay:
    x-ot-visibility:
      role: Protection relay
      protocols: [MMS, GOOSE]
    networks:
      station:
        ipv4_address: 192.0.2.50
```

The AtomICS adapter emits a host observation and one port observation per reported port. Source labels, asset metadata, and port labels describe what the export contains. The report preserves the distinction between attribution to a declared service and verification of a protocol.

| Visibility | Meaning |
| --- | --- |
| `observed` | Asset or port evidence was matched to the topology entry. |
| `not_in_export` | A topology entry on the export network had no matching record in this file. |
| `outside_export_segment` | The topology entry is attached to a different network. |
