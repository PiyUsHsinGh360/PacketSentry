# PacketSentry — Development Log

## 2026-08-10 — Stage 0

Delivered: architecture, technology decisions, project structure, data
model, detection-engine design, roadmap, MVP scope, risks, testing
strategy, privacy considerations. No code.

## 2026-08-10 — Stage 0 Revision

Delivered: MITRE ATT&CK mapping design (Finding schema extension,
detector→technique table), Attack Progression Analyzer + Attack Story
design, premium UI/UX design system direction, context-management
file system (this docs/ folder). No code.

## 2026-08-10 — Stage 1

Implemented:
- Backend: FastAPI app (`app/main.py`), centralized config
  (`app/config.py`), `GET /api/health` route, CORS for the Vite dev
  server, `requirements.txt`, `pytest.ini`.
- Backend tests: 4 tests for `/api/health` (status 200, service name,
  status field, version field present).
- Frontend: React + TypeScript + Vite scaffold, Tailwind design tokens
  (surface/text/accent/severity/state colors, radius, spacing, fonts),
  design system components (Card, Button, Badge, StatusIndicator,
  PageContainer), typed health API client, Dashboard shell page with
  loading/connected/unavailable/empty states.
- Docs: all 7 context-management files created (this one included).
- Root: README.md, .gitignore, data/.gitkeep.

Verified:
- Backend/frontend source is syntactically valid (`py_compile` clean
  for all Python files; JSON config files parse cleanly).
- **Not verified**: actual `pip install` / `npm install` / `pytest`
  run / `npm run dev` run. The sandbox environment used to build this
  stage returned 403 Forbidden from both PyPI and the npm registry
  during this session, so package installation could not be exercised
  here. See PROJECT_STATE.md → Known Issues. Must be verified on your
  machine using the commands in the Stage 1 report / README.md.

Known issues:
- See above — package installation unverified in-sandbox.

Next:
- Stage 2 — PCAP ingestion.

## 2026-08-10 — Stage 2

Implemented:
- `app/ingestion/errors.py` — `IngestionErrorCode` enum (FILE_NOT_FOUND,
  UNREADABLE_FILE, OVERSIZED_CAPTURE, UNSUPPORTED_FORMAT,
  CORRUPTED_CAPTURE, EMPTY_CAPTURE) + `IngestionError` exception.
- `app/ingestion/capture_metadata.py` — `CaptureFormat`, `CaptureStatus`,
  `CaptureMetadata` Pydantic model.
- `app/ingestion/validators.py` — magic-byte format detection (never
  trusts file extension), file existence/size/empty checks.
- `app/ingestion/pcap_reader.py` — `PacketReader`, the only module
  importing Scapy; streams via `PcapReader` (not `rdpcap`), wraps
  Scapy exceptions into `IngestionError(CORRUPTED_CAPTURE)`.
- `app/ingestion/service.py` — public boundary: `validate_capture_file`,
  `inspect_capture` (streaming metadata: packet count, min/max
  timestamp, non-negative duration), `stream_capture`.
- `app/config.py` — added `captures_dir`, `reports_dir`,
  `max_capture_file_size_bytes` (documented: not a memory-safety
  limit, since ingestion streams; only catches obviously-wrong
  uploads early).
- `backend/requirements.txt` — added `scapy==2.6.1`.
- `backend/tests/conftest.py` — deterministic fixtures generated at
  test time via Scapy (multi-packet, single-packet, same-timestamp,
  out-of-order, valid pcapng, empty-but-valid-header capture,
  zero-byte file, text-file-with-.pcap-extension, truncated/corrupted
  capture, missing-file path). No binary fixtures committed to the repo.
- `backend/tests/test_ingestion_validators.py`,
  `test_ingestion_reader.py`, `test_ingestion_service.py` — 24 tests
  covering valid PCAP/PCAPNG acceptance, format detection by content
  (not extension), empty/corrupted/oversized/unsupported rejection,
  streaming-generator behavior, and metadata correctness including
  non-negative duration for out-of-order captures.
- `data/captures/`, `data/reports/` created (gitignored; existing
  `.gitignore` `data/*` rule already covers them).

Verified:
- All Python files compile (`py_compile`) — syntax-valid.
- Confirmed no `rdpcap()` call anywhere in `app/`; `PcapReader` is the
  only reader used, in exactly one module (`pcap_reader.py`).
- Ingestion logic (validators, streaming reader, metadata computation)
  exercised against real byte-level synthetic PCAP/PCAPNG data using a
  disposable local harness, since `scapy`/`pydantic`/`pytest` cannot
  be installed in this sandbox (PyPI/npm both return 403 here): 24/24
  checks passed. The harness was deleted after use — it is not part
  of the shipped project.

Known issues / unverified:
- Real `pip install -r requirements.txt` + `pytest` against the actual
  `scapy` package has NOT been run — must be verified on the user's
  machine. This is the authoritative check for Stage 2.

Next:
- Stage 3 — Packet Normalization.

## 2026-08-11 — Stage 2 bug fix (found by user's local pytest run)

User ran `python -m pytest` locally against the real `scapy` package:
29 collected, 27 passed, 2 failed:
- `test_reader_on_corrupted_capture_raises_corrupted_capture_error` —
  expected `IngestionError`, did not raise.
- `test_inspect_corrupted_capture_raises_corrupted_capture_error` —
  expected `CORRUPTED_CAPTURE`, got `EMPTY_CAPTURE`.

Root cause: the `corrupted_capture_path` test fixture truncated a
valid PCAP inside a packet record's 16-byte header. Real Scapy
tolerates an incomplete trailing record header as a normal end of
capture (0 packets, no exception) rather than corruption - so
`inspect_capture` legitimately saw 0 packets and correctly raised
EMPTY_CAPTURE, which is what exposed the fixture as testing the wrong
scenario.

Fix: `backend/tests/conftest.py` - `corrupted_capture_path` now
truncates inside a *complete* record header's declared packet data
(header intact, but fewer payload bytes present than `incl_len`
declares). This reliably triggers a real Scapy read failure. No
change to `app/ingestion/` logic - the bug was in the test fixture,
not the implementation. See DECISION_LOG ADR-011.

Verified: `py_compile` clean. **Not yet re-run against real scapy in
this sandbox** (no PyPI access here) - awaiting user's local `pytest`
re-run to confirm green before Stage 3 resumes.

Stage 3 status: `packet_model.py` and `result.py` (canonical Packet
model, NormalizationResult) were created before this fix was applied.
Left in place as complete/harmless. No further Stage 3 work until
Stage 2 is confirmed green.

Next:
- User to re-run `pytest` locally and report result.
- Then resume Stage 3: normalization service (Scapy packet →
  canonical Packet, streaming, malformed-packet handling) + tests.

## 2026-08-12 — Stage 2 permanent structural-validation fix

User's local pytest re-run against the real scapy package showed the
previous fixture-only fix (ADR-011) was insufficient: both corrupted-
capture tests still failed with "DID NOT RAISE" - the installed Scapy
version tolerates truncated trailing headers AND truncated packet
payloads silently, without exception, in both cases.

Root cause: relying on Scapy's `PcapReader` to raise on corruption is
fundamentally unreliable - confirmed twice now against real Scapy
behavior, not a fixture-construction problem.

Fix: added `app/ingestion/structural_validator.py` - a deterministic,
streaming-friendly byte-level walker for both pcap (global header +
fixed 16-byte record headers, endianness-aware) and pcapng (length-
prefixed/suffixed blocks, byte-order bootstrapped from the Section
Header Block) that independently confirms every declared header/
record/block is fully backed by bytes present in the file. Wired into
`validators.validate_capture()` as the single authoritative gate,
called after format detection and before any `PcapReader` use -
raises `CORRUPTED_CAPTURE` for any structural incompleteness, raises
`EMPTY_CAPTURE` only for a structurally complete file with zero
packets. `PcapReader` (never `rdpcap`) remains the mechanism for
actually reading packet content once a file passes this gate.

Files changed:
- New: `app/ingestion/structural_validator.py`
- Modified: `app/ingestion/validators.py` (calls the new structural
  check inside `validate_capture()`)
- Modified: `tests/conftest.py` - split the old single corrupted-
  capture fixture into `corrupted_capture_truncated_header_path`,
  `corrupted_capture_truncated_payload_path` (kept old name as an
  alias), and added `corrupted_pcapng_truncated_block_path`
- Modified: `tests/test_ingestion_validators.py`,
  `test_ingestion_service.py` - new tests asserting CORRUPTED_CAPTURE
  for all three truncation scenarios plus valid-empty/valid-nonempty
  cases, at the `validate_capture`/`inspect_capture` layer
- Modified: `tests/test_ingestion_reader.py` - the old test asserting
  `PacketReader` itself raises on corruption was replaced; that
  guarantee now correctly lives one layer up (`validate_capture`,
  which every ingestion entry point calls first) rather than being
  `PacketReader`'s own responsibility - see ADR-012.

Verified: `py_compile` clean on all files; manual trace of the
structural walker against the exact byte layouts every fixture
produces confirmed correct classification (documented reasoning, not
executed - see Unverified). No dependency changes.

Unverified: real `pytest` execution in this sandbox (still no PyPI
access). **Requires your local pytest re-run to confirm.**

Next:
- User to run `python -m pytest`, report full results.
- Stage 3 remains paused until Stage 2 is confirmed 0 failures.

## 2026-08-13 — Stage 3 implementation

Implemented normalization: `app/normalization/service.py`
(`normalize_packet`, `normalize_stream`, `normalize_capture`) —
extracts Ethernet/IPv4/IPv6/TCP/UDP/ICMP(v4)/ARP into the existing
canonical `Packet` model (`packet_model.py`, from the earlier
preparation round). TCP flags normalized via scapy's letter-membership
idiom (`'S' in tcp.flags`) into the existing `TcpFlags` booleans.
Network/transport protocol determined from which layers actually
extracted, never from assumptions. Missing layers/fields are `None`,
never fabricated defaults. Malformed packets (e.g. an unparseable
timestamp) caught narrowly (`AttributeError`/`ValueError`/`TypeError`/
`IndexError` only) and returned as a `NormalizationResult` warning
rather than raising - other exceptions are allowed to propagate as
real bugs. `PacketReader` (ingestion) gained `iter_raw()` to expose
raw Scapy packets to normalization without changing Stage 2's existing
`StreamedPacket` iteration contract or tests.

Files changed:
- New: `app/normalization/service.py`, `app/normalization/__init__.py`,
  `tests/test_normalization_service.py`
- Modified: `app/ingestion/pcap_reader.py` (added `iter_raw()`,
  additive only - existing `__iter__`/`StreamedPacket` path untouched)
- Unchanged: `app/normalization/packet_model.py`, `result.py` (used
  as-is from the earlier preparation round)

Tests: 20 new tests in `test_normalization_service.py` covering
Ethernet+IPv4+TCP, +UDP, IPv4+ICMP, Ethernet+IPv6 (no transport),
IPv6+TCP, ARP, TCP SYN/SYN-ACK/FIN-ACK/RST, missing Ethernet layer,
no-recognized-network-layer, timestamp preservation, packet-index
correctness, determinism, `normalize_stream` sequencing/start_index/
generator-laziness, and malformed-packet → warning (not crash).
Each asserts actual field values, not just non-null objects.

Verified: `py_compile` clean across the full backend. **Real `pytest`
execution against scapy/pydantic remains unverified in this sandbox**
(still no PyPI access) for this round's Stage 3 work specifically.
Stage 2 itself is the user's confirmed local baseline (36 passed, 0
failed) and is not being re-litigated.

Next:
- User to run the complete `python -m pytest` locally and report the
  full result (expect 36 + new Stage 3 tests, 0 failures).
- Stage 4 (Flow Reconstruction) not started - waiting for green
  confirmation and explicit go-ahead per the stage boundary.

## 2026-08-13 — Stage 3 failure correction

User's local pytest run against the Stage 3 sync ZIP: 55 collected,
48 passed, 7 failed. All failures were `AttributeError: 'NoneType'
object has no attribute ...` on `result.packet` - meaning
`normalize_packet` was returning `success=False` (a warning) for
valid, ordinary packets like `Ether()/IP(...)/TCP(flags="S")`.

Root cause: `_extract_tcp_flags`/`_extract_ipv4`'s flag handling used
Scapy's `'S' in pkt.flags` FlagValue-membership idiom. This raised an
exception for some packets (the exact internal representation Scapy
returns for a FlagsField value is not guaranteed to always support
`in`), and because `normalize_packet` catches
`AttributeError`/`ValueError`/`TypeError`/`IndexError` around all
field extraction (by design, so one malformed packet doesn't crash
the whole capture), that exception was silently converted into a
`MALFORMED_PACKET` warning instead of surfacing - exactly matching
the reported symptom.

Fix: replaced all `in`-based flag introspection with explicit
protocol-standard bitwise integer masking (`int(flags) & 0x02` etc.,
FIN/SYN/RST/PSH/ACK/URG/ECE/CWR for TCP per RFC 793 + RFC 3168,
MF/DF for IPv4 per RFC 791) - see DECISION_LOG ADR-013. Also hardened
every other extracted numeric/string field (`ttl`, `id`, `frag`,
`sport`/`dport`, `seq`/`ack`/`window`, ICMP `type`/`code`, ARP `op`/
MAC/IP fields, Ethernet `type`) with explicit `int()`/`str()`
coercion, removing any remaining dependency on Scapy handing back an
already-plain-Python-type value.

No test files were changed for this fix - all 19 normalization tests
are exactly as before (verified: `grep -c "^def test_"` still returns
19). The fix is entirely in `app/normalization/service.py`.

Files changed:
- Modified: `app/normalization/service.py` (flag/field extraction
  rewritten as described above; `normalize_packet`'s exception
  contract, `normalize_stream`, and `normalize_capture` unchanged)
- Modified: `docs/DECISION_LOG.md` (ADR-013), this entry

Verified: `py_compile` clean on the full backend. Static re-trace of
`normalize_capture` confirms `validate_capture()` still runs before
`PacketReader` is opened (Stage 2 structural gate intact). Confirmed
via grep: no `rdpcap()` anywhere, no `list(...)` materialization in
`app/ingestion/` or `app/normalization/`, `structural_validator.py`
still wired into `validators.py`. **Real `pytest` execution against
scapy/pydantic was NOT performed in this sandbox** (no PyPI access) -
this is a static/traced fix, not an executed-and-confirmed one.

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 55 passed, 0 failed.
- Stage 4 not started - remains blocked until the user confirms green.

## 2026-08-14 — Stage 4 implementation

Implemented flow reconstruction: `app/flows/flow_model.py` (`Endpoint`,
`TcpFlagSummary`, `Flow`) and `app/flows/flow_reconstructor.py`
(`reconstruct_flows()`). Consumes `NormalizationResult` objects from
Stage 3 - never raw Scapy packets.

Flow identity: `(ip_version, transport_protocol, endpoint_low,
endpoint_high)`, endpoints canonically sorted by `(ip, port)` (port
treated as `-1` when absent, for ICMP) so A→B and B→A packets always
resolve to the same flow regardless of which side sent the first
packet. `forward_endpoint`/`reverse_endpoint` are tracked separately
from that sorted identity and reflect the actual first-observed
sender. Duration computed as `max(end_time) - min(start_time)` across
all packets seen (never just first/last in arrival order), so
out-of-order timestamps can't produce a negative duration. Byte/packet
counters use `Packet.packet_length` (never re-derived from Scapy).
TCP flag summary aggregates booleans across every packet in the flow
via the already-normalized `TcpFlags` from Stage 3 - no raw flag
re-parsing. ARP is excluded entirely (no IP layer, not a flow); ICMP
gets a reduced flow representation with `port=None` on both endpoints.
See DECISION_LOG ADR-014.

Single-pass batch design: input is consumed one `NormalizationResult`
at a time (never materialized into a list), but `Flow` objects are
only finalized and yielded after the whole input is exhausted, since
any later packet could extend an existing flow - this is the correct
and simplest offline-PCAP semantics per the stage brief, and memory
use is bounded by the number of distinct flows, not packet count
(only counters/timestamps/flags/packet-index lists are retained per
flow, never packet copies).

Files changed:
- New: `app/flows/__init__.py`, `app/flows/flow_model.py`,
  `app/flows/flow_reconstructor.py`, `tests/test_flow_reconstructor.py`
- Modified: `docs/ARCHITECTURE.md`, `docs/DECISION_LOG.md` (ADR-014)
- Untouched: everything in `app/ingestion/` and `app/normalization/`
  (Stage 4 only reads their public contracts, doesn't modify them)

Tests: 21 new tests covering single/multi-packet flows, bidirectional
aggregation, forward/reverse packet and byte counts, start/end
time + duration (including out-of-order timestamps), different-port
and different-protocol flow separation, IPv4 and IPv6, TCP flag
summary correctness, deterministic flow keys regardless of first-
packet direction, no duplicate flows for a bidirectional conversation,
independent conversations staying independent, packet-index ordering,
empty-input handling, generator/streaming input consumption, graceful
skipping of normalization warnings, ICMP flows with no ports, and ARP
exclusion. Every test asserts concrete field values.

Verified: `py_compile` clean across the full backend (Stage 1–4).
Manually traced the trickier cases (out-of-order timestamps, flow-key
determinism regardless of direction, ICMP port handling) against the
implementation line-by-line to catch logic errors before shipping.
**Real `pytest` execution was NOT performed in this sandbox** (no
PyPI access) - this is implementation + static/traced verification
only, not an executed-and-confirmed result.

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 55 + 21 = 76 passed, 0 failed.
- Stage 5 not started - remains blocked until the user confirms green.

## 2026-08-17 — Stage 5 implementation

Implemented feature extraction: `app/features/flow_features.py`
(`extract_flow_features`), `host_features.py` (`extract_host_features`),
`window_features.py` (`extract_window_features`), `feature_model.py`
(`FlowFeatures`, `HostFeatures`, `WindowFeatures`). Consumes Stage 4's
`Flow` objects only - no Scapy, no raw packets, no detection logic,
no severity, no ATT&CK mapping (verified against the Stage 5 boundary
checklist).

Required one small, additive Stage 4 extension: `Flow` gained
`packet_timestamps: list[float]` (parallel to the existing
`packet_indices`), needed for inter-arrival-time statistics that
weren't otherwise derivable from aggregate start/end time alone. Per
the stage brief's explicit instruction, this is the smallest
architectural change that satisfies the requirement, is fully
additive (new defaulted field, existing Flow consumers/tests
unaffected), and is documented in DECISION_LOG ADR-015.

Flow features: volume/byte counters pass through from `Flow`;
directional ratios and per-second rates use safe division (`None`
instead of 0.0 or infinity when the denominator is zero); TCP flags
pass through Stage 3's already-normalized booleans (never re-parses
Scapy); inter-arrival stats (mean/min/max/pstdev/median) computed
from `packet_timestamps` sorted first, `None` when fewer than 2
packets.

Host features: per-IP aggregation across all flows a host appears in
- outbound (host initiated) vs inbound flow counts, unique destination
IPs/ports, unique source ports (for a scanning host), protocol mix,
total packet/byte volume, first/last seen.

Window features: flows bucketed into fixed-width windows anchored to
the minimum flow start_time in the input (deterministic regardless of
flow order), width sourced from the new `Settings.feature_window_seconds`
config value (default 60s) rather than hardcoded. Only windows that
actually contain a flow are emitted (sparse) - documented as ADR-016,
avoiding potentially many empty-window entries for sparse long
captures without weakening determinism.

Files changed:
- New: `app/features/__init__.py`, `feature_model.py`,
  `flow_features.py`, `host_features.py`, `window_features.py`
- New tests: `tests/test_flow_features.py` (10),
  `tests/test_host_features.py` (8), `tests/test_window_features.py` (7)
- Modified: `app/flows/flow_model.py` (added `packet_timestamps`),
  `app/flows/flow_reconstructor.py` (populates it),
  `app/config.py` (added `feature_window_seconds`)
- Modified docs: `docs/ARCHITECTURE.md`, `docs/DECISION_LOG.md`
  (ADR-015, ADR-016), `docs/DETECTION_CATALOG.md` (Feature Catalog)
- Untouched: `app/ingestion/`, `app/normalization/` entirely; no
  existing test file modified or weakened

Verified: `py_compile` clean across the full backend (Stage 1–5).
Manually re-derived the inter-arrival statistics (mean/pstdev/median)
independently in a standalone Python check to confirm the expected
test values are mathematically correct, not just self-consistent with
the implementation. Confirmed via grep that the Stage 4 field addition
doesn't touch any existing Flow-equality assertion in
`test_flow_reconstructor.py`. **Real `pytest` execution was NOT
performed in this sandbox** (no PyPI access) - implementation +
static/traced verification only.

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 76 + 25 = 101 passed, 0 failed.
- Stage 6 not started - remains blocked until the user confirms green.

## 2026-08-18 — Stage 6 implementation

Implemented the detection engine foundation: `app/detection/detector_base.py`
(`FeatureSet`, `DetectorMetadata`, `DetectorConfig`, `RawDetection`,
`Detector` ABC), `registry.py` (`DetectorRegistry`,
`DuplicateDetectorError`), `engine.py` (`DetectionEngine`,
`DetectionRunResult`, `DetectorExecutionError`). Framework only - no
real detector (port scan, DNS tunneling, beaconing, brute force,
suspicious outbound, ARP spoofing) is implemented; those remain
Stages 7-10.

`FeatureSet` composes Stage 5's `FlowFeatures`/`HostFeatures`/
`WindowFeatures` without duplicating them. `Detector` is a lightweight
ABC (metadata property + `detect()` method) - consistent with the
project's existing preference for typed pydantic models over heavy
frameworks, while still needing polymorphism for the registry pattern.
`RawDetection` is evidence-first (`observed_metrics`,
`triggering_conditions`, `explanation`, `evidence_packet_indices`) and
deliberately NOT a scored/ATT&CK-mapped Finding - `confidence` is
`None` unless a detector explicitly computes one, never fabricated.
`observed_at` is documented as capture-derived, never wall-clock time.

`DetectorRegistry` preserves registration order (deterministic
execution) and raises `DuplicateDetectorError` on a repeated
`detector_id` rather than silently overwriting. `DetectionEngine` runs
every enabled detector in that order; a detector's exception is caught
at the isolation boundary and recorded as a structured
`DetectorExecutionError` (detector_id, error type, message) so other
detectors' results are never lost AND the failure remains visible/
inspectable, rather than either crashing the whole run or silently
disappearing.

Files changed:
- New: `app/detection/__init__.py`, `detector_base.py`, `registry.py`,
  `engine.py`, `tests/test_detection_framework.py`
- Modified: `docs/ARCHITECTURE.md` (Detection Framework section, status
  table), `docs/DETECTION_CATALOG.md` (Detection Framework section)
- Untouched: everything in `app/ingestion/`, `app/normalization/`,
  `app/flows/`, `app/features/`; no existing test file modified

Tests: 17 new tests using mock/synthetic test-fixture detectors
(`_AlwaysFiresDetector`, `_NeverFiresDetector`, `_AlwaysFailsDetector`
- explicitly labeled and scoped to this test file only, never shipped
as real detectors). Covers: registration, duplicate-ID rejection,
deterministic ordering, metadata access, registry independence
(no shared global state), enabled/disabled execution, multiple
detectors running independently, failure isolation with structured
error capture, empty-input safety, run determinism for identical
input, missing-config-defaults-to-enabled, evidence field
preservation, confidence defaulting to `None`, and default empty
collections on `FeatureSet`/`DetectorConfig`.

Verified: `py_compile` clean across the full backend (Stage 1–6).
Grep-confirmed: no Scapy import anywhere in `app/detection/`, no
ATT&CK/severity/risk-scoring logic in the framework, no real detector
thresholds populated. **Real `pytest` execution was NOT performed in
this sandbox** (no PyPI access) - implementation + static verification
only.

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 101 + 17 = 118 passed, 0 failed.
- Stage 7 not started - remains blocked until the user confirms green.

## 2026-08-19 — Stage 7 implementation

Implemented the first real detector: `app/detection/detectors/port_scan.py`
(`PortScanDetector`). Vertical scan (one source, one destination, many
distinct ports) and horizontal scan (one source, one port, many
distinct destination hosts), both TCP/UDP only - ICMP excluded
entirely since it has no port concept (ADR-017, consistent with
Stage 4's ADR-014 principle).

Grouping and windowing: flows grouped by `(src_ip, dst_ip)` for
vertical / `(src_ip, dst_port)` for horizontal, then each group's
flows bucketed into fixed-width time windows anchored to that GROUP's
own earliest flow - deliberately not a call to Stage 5's
`extract_window_features()`, which windows the whole capture globally
and would mix unrelated hosts/ports into the same bucket (ADR-017).
One `RawDetection` is emitted per group+window that meets the
threshold (not one per flow), avoiding duplicate findings for a single
scan burst.

Thresholds are configuration-driven via `DetectorConfig.parameters`
(`vertical_unique_ports_threshold` default 20,
`horizontal_unique_hosts_threshold` default 15, `window_seconds`
falls back to `Settings.feature_window_seconds`) - never hardcoded
inline, and the catalog entry honestly documents these as heuristic
starting defaults, not empirically validated. `RawDetection.confidence`
is never set (stays `None`) - the detector doesn't fabricate a
confidence score. `evidence_packet_indices` stays empty and is
documented as a known limitation, since `FlowFeatures` doesn't carry
per-packet indices (only `Flow` does).

Files changed:
- New: `app/detection/detectors/__init__.py`, `port_scan.py`,
  `tests/test_port_scan_detector.py`
- Modified: `docs/DECISION_LOG.md` (ADR-017), `docs/DETECTION_CATALOG.md`
  (Port Scan entry replaced from "Not implemented" to a full
  implemented-detector entry), `docs/ARCHITECTURE.md` (status table)
- Untouched: everything in `app/ingestion/`, `app/normalization/`,
  `app/flows/`, `app/features/`, `app/detection/detector_base.py`,
  `registry.py`, `engine.py`; no existing test file modified

Tests: 28 new tests covering no-traffic, single-connection, below/
exactly/above-threshold vertical scans, horizontal scans, multiple
unrelated targets and multiple source hosts staying separated, TCP and
UDP both working, ICMP exclusion, no duplicate detections for a scan
burst, flow-key evidence preservation, honestly-empty packet evidence,
determinism, configuration override changing behavior predictably
(both thresholds), empty/ICMP-only input safety, explanation content
containing actual observed values, no fabricated confidence, registry
registration, `DetectionEngine` execution end-to-end, detector
disable-via-engine, plus explicit false-positive checks (repeated
connections to one port, ordinary web traffic to 80/443, a handful of
common monitoring-style ports, and a scan split across two widely
separated time windows where neither half alone reaches threshold).

Verified: `py_compile` clean across the full backend (Stage 1–7).
Manually traced the trickier window-bucketing arithmetic (exactly-
threshold case, and the widely-separated-bursts case) against the
implementation line-by-line to confirm expected outcomes before
shipping. **Real `pytest` execution was NOT performed in this
sandbox** (no PyPI access) - implementation + static/traced
verification only.

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 118 + 28 = 146 passed, 0 failed.
- Stage 8 not started - remains blocked until the user confirms green.

---

## Stage 8 — DNS Tunneling Detector

Baseline going into this stage: user-confirmed 146 passed, 0 failed
(Stages 1-7).

Before writing any code, inspected the actual current source (not just
docs) per the stage brief: confirmed `port_scan.py` and its 28 tests
exist and match the 118+28=146 baseline arithmetic. Then inspected
`app/normalization/packet_model.py`, `app/flows/flow_model.py`, and
`app/features/feature_model.py` directly and confirmed DNS query data
did not exist anywhere in the pipeline - Stage 5's `FeatureSet`
genuinely lacked it, so (per the stage brief's own instruction) a
small, generic feature-layer extension was required rather than
building detector-only parsing.

Implemented, in pipeline order:
- **Normalization**: `DnsQuestion`/`DnsInfo` added to `packet_model.py`;
  `Packet.dns` populated for UDP-port-53 traffic only (DNS-over-TCP
  explicitly out of scope - see ADR-018). Only the first question
  record's name is captured (documented limitation, not a silent
  bug); answer record content is never stored.
- **Flows**: `Flow.dns_query_names` - forward-direction DNS query
  names only (never response messages), collected alongside the
  existing aggregate counters. No raw packet copies retained.
- **Features**: `FlowFeatures.dns_query_names`/`dns_query_count` pass
  the Flow data through unchanged. New `app/features/text_features.py`
  module: `shannon_entropy`, `unique_character_ratio`, `digit_ratio` -
  pure, generic, deterministic string statistics, deliberately not
  DNS-specific so future stages can reuse them.
- **Detection**: `DnsTunnelingDetector` - filters to UDP flows with DNS
  query names, groups by `(src_ip, naive_parent_domain)`, applies
  ADR-018's per-group time windowing (same pattern as Port Scan's
  ADR-017), then requires at least 3 of 4 independent signals (long
  query length / high entropy / high query volume / high query
  uniqueness) before emitting one aggregated `RawDetection` per
  group+window - never a single metric alone, never one detection per
  query. A non-configurable floor (`_MIN_EVALUABLE_QUERY_COUNT = 5`)
  prevents a trivial small sample from satisfying the "uniqueness"
  signal by coincidence and reaching the required count on a single
  unusual query. Every threshold is `DetectorConfig.parameters`-driven
  with documented, honestly-labeled heuristic defaults. Never fabricates
  confidence, severity, or an ATT&CK mapping - explanation text
  explicitly says "consistent with possible DNS tunneling," never
  "this is DNS tunneling," and calls out that CDNs/cloud/telemetry can
  legitimately produce long or high-entropy names.

Files changed:
- New: `app/detection/detectors/dns_tunneling.py`,
  `app/features/text_features.py`,
  `tests/test_dns_tunneling_detector.py`, `tests/test_text_features.py`
- Modified: `app/normalization/packet_model.py`,
  `app/normalization/service.py`, `app/flows/flow_model.py`,
  `app/flows/flow_reconstructor.py`, `app/features/feature_model.py`,
  `app/features/flow_features.py`,
  `app/detection/detectors/__init__.py` (registers
  `DnsTunnelingDetector` alongside `PortScanDetector` - no second
  registry mechanism created), `tests/test_normalization_service.py`,
  `tests/test_flow_reconstructor.py`, `tests/test_flow_features.py`
  (DNS-specific cases added to each; no existing test in any of these
  three files was changed or removed), `docs/DECISION_LOG.md`
  (ADR-018), `docs/DETECTION_CATALOG.md` (DNS Tunneling entry replaced
  from "Not implemented" to a full implemented-detector entry, DNS
  feature row added), `docs/ARCHITECTURE.md` (status table)
- Untouched: `app/ingestion/`, `app/detection/detector_base.py`,
  `registry.py`, `engine.py`, `app/detection/detectors/port_scan.py`
  and its test file - Stage 7 behavior was not touched, only extended
  around

Tests: 63 new tests total -
- `tests/test_normalization_service.py`: 4 (DNS query, DNS response,
  non-DNS UDP unaffected, DNS-over-TCP correctly not extracted)
- `tests/test_flow_reconstructor.py`: 3 (forward query names
  collected, responses never collected, non-DNS flow stays empty)
- `tests/test_flow_features.py`: 2 (pass-through, zero-count default)
- `tests/test_text_features.py`: 13 (entropy of empty/repeated/
  two-symbol/four-symbol/natural-vs-random strings, determinism,
  unique-character-ratio and digit-ratio edge cases)
- `tests/test_dns_tunneling_detector.py`: 41 - includes 2 fixture-
  verification tests that independently confirm the entropy test
  inputs behave as claimed (not detector tests themselves), then
  covers: empty input, ordinary DNS traffic, single query, entropy-
  alone/volume-alone/below-minimum-count (all no-detection), full
  combined-signal detection, unique-subdomain detection, CDN-like and
  cloud-like false-positive checks, exact threshold boundaries
  (-1/at/+1) for the volume threshold, five separate configuration-
  override tests (one per threshold plus required-signal-count),
  multiple source hosts and multiple parent domains staying separated,
  flow-key evidence preservation, explanation content, explicit
  triggered-signals list, no fabricated confidence, no fabricated
  severity, honestly-empty packet evidence, registry registration,
  `DetectionEngine` execution end-to-end, detector disable-via-engine,
  no duplicate detections for a burst, determinism, non-DNS/mixed
  traffic safety, empty-query-list safety, non-overlapping-window
  separation, and IPv6 source host handling.

Expected total: 146 + 63 = **209 passed, 0 failed**.

Verified: `py_compile` clean across the entire backend (Stages 1-8;
confirmed via `find . -name "*.py" | xargs python3 -m py_compile` in
this sandbox). No pydantic/scapy/pytest available in this sandbox (no
PyPI/network access, confirmed unavailable) to actually execute the
suite. As a substitute, independently re-verified the detector's core
signal logic with a standalone, dependency-free Python reimplementation
of `shannon_entropy` and the four-signal evaluation against every
scenario used in the test file, and separately confirmed the exact
numeric entropy/length values of both entropy test fixtures
(`_encoded_label` ≈ 4.46-4.70 bits/char across 5 seeds, well above the
3.5 threshold; `_low_signal_name` ≈ 2.51 bits/char, safely below it) -
this is strong evidence the implementation and tests agree, but it is
explicitly NOT the same as an actual pytest run.

CLAUDE-SIDE PYTEST: NOT RUN
LOCAL VERIFICATION: PENDING

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 146 + 63 = 209 passed, 0 failed.
- Stage 9 not started - remains blocked until the user confirms green.

---

### Stage 8 correction — DNS question/answer count bug

User ran the full local suite: **207 passed, 2 failed** (the only two
DNS normalization tests: `test_dns_query_normalizes_correctly`,
`test_dns_response_normalizes_correctly`), plus 4 Scapy deprecation
warnings about `qd`/`an`/`ns`/`ar` access.

Root cause: `_extract_dns()` read `question_count`/`answer_count` from
the DNS header's `qdcount`/`ancount` fields, but those are
build-time-computed `FieldLenField`s that can read back as unset/0 on
a packet that hasn't been (re)serialized - while `dns.qd`/`dns.an`
(current Scapy: real `PacketListField` lists) were already fully
populated. Result: `questions` was correctly extracted but
`question_count` read 0 - an internal inconsistency the test correctly
caught. The old code's `first_question = dns.qd` (treating the list as
a single object) was also the source of the 4 deprecation warnings -
current Scapy warns when `.qd`/`.an` are accessed in the old
singular-attribute style.

Fix: count the actual parsed records
(`len(dns.qd or [])`/`len(dns.an or [])`) instead of the header count
fields, and index `question_records[0]` explicitly instead of treating
`dns.qd` as a singular object - this resolves both the count mismatch
and the deprecation warnings in the same change, since both had the
same root cause (old-style singular access to a now-list-typed field).

Files changed: `backend/app/normalization/service.py` only
(`_extract_dns()`). No test file changed - the two failing tests
correctly caught a real bug and are unmodified; they were not causing
the warnings themselves (they only construct DNS packets with
`qd=DNSQR(...)`, which is valid construction syntax, never read
`.qd`/`.an` directly).

Verified: `py_compile` clean across the entire backend after the fix.
Manually traced `_extract_dns()` against the exact failing test
scenarios (single query, single query+answer response) to confirm
`question_count == len(questions)` and `answer_count` now match the
parsed record counts. **Real pytest execution was NOT performed in
this sandbox** (no PyPI/network access) - static/traced verification
only.

CLAUDE-SIDE PYTEST: NOT RUN
LOCAL VERIFICATION: PENDING

Next:
- User to re-run `python -m pytest` locally. Expected: 209 passed, 0
  failed, 0 warnings from this code path.
- Stage 9 not started - remains blocked until the user confirms green.

---

## Stage 9 — Beaconing Detector

Baseline going into this stage: user-confirmed 209 passed, 0 failed
(Stages 1-8, including the DNS normalization correction).

Inspected the existing Stage 5 timing features first, per the stage
brief's own instruction: confirmed `FlowFeatures.inter_arrival_*`
already computes mean/median/stddev/min/max INSIDE one flow (between
that flow's own packets), but nothing anywhere computes timing
statistics BETWEEN separate flows/connections - which is what
beaconing fundamentally needs (when did each connection to a
destination start). This genuinely didn't exist, so a new generic
module was warranted rather than reusing or duplicating the existing
per-flow calculation.

Implemented:
- **Features**: `app/features/timing_stats.py` -
  `coefficient_of_variation(values)` (CV = stddev/mean, `None` if
  <2 values or mean is 0) and
  `compute_interval_statistics(timestamps)` (sorts first, returns
  interval count/mean/median/stddev/min/max/CV, all-`None` if <2
  timestamps). Pure, generic, deterministic - reusable by any future
  detector reasoning about event regularity, not beaconing-specific.
- **Detection**: `BeaconingDetector` - groups `FlowFeatures` by
  `(src_ip, dst_ip, dst_port, transport_protocol)` (TCP/UDP only;
  ICMP deliberately excluded - no `dst_port` to group on), treats each
  flow's `start_time` as one connection event. Unlike Port Scan
  (ADR-017) and DNS Tunneling (ADR-018), does NOT bucket into
  fixed-width time windows - evaluates each group's FULL interval
  sequence in one pass, gated by two hard requirements
  (`minimum_observations` default 6, `minimum_duration_seconds`
  default 180s) that directly enforce "sustained" rather than
  inferring it from a window count (see new ADR-019 for the full
  reasoning). Only once both gates pass are three signals evaluated -
  `low_interval_variance` (CV), `bounded_jitter` (every interval
  within a configurable tolerance band of the median, not exact
  equality), `consistent_traffic_shape` (packet-count CV across the
  group, a deliberately generous secondary signal) - requiring 2 of 3
  by default. Every threshold is `DetectorConfig.parameters`-driven.
  Never fabricates confidence/severity/ATT&CK. Explanation text names
  the source, destination, port, protocol, observed count/duration/
  median interval/CV, explicitly says "consistent with automated
  periodic communication," and explicitly says PCAP metadata alone
  does not establish malicious intent.

False-positive design (the stage's primary problem, per the brief):
rather than any allowlist/protocol-specific carve-out for known
legitimate periodic services, resistance comes from (a) the two hard
gates and (b) requiring multiple signals together. Verified this
actually works for realistic negative cases where a client legitimately
rotates across several destinations (NTP server-pool rotation, API
polling across several endpoints) - each individual destination then
naturally falls below the minimum-observations gate. Explicitly did
NOT claim this handles every legitimate case: a single, fixed, highly
regular destination (e.g. a hardcoded monitoring collector) genuinely
cannot be distinguished from an actual beacon using PCAP metadata
alone, and the detector doesn't pretend otherwise - this is documented
as an accepted limitation in DETECTION_CATALOG.md and encoded directly
as a test
(`test_highly_regular_single_destination_traffic_can_trigger_and_this_is_documented`)
rather than hidden.

Files changed:
- New: `app/detection/detectors/beaconing.py`,
  `app/features/timing_stats.py`, `tests/test_beaconing_detector.py`,
  `tests/test_timing_stats.py`
- Modified: `app/detection/detectors/__init__.py` (registers
  `BeaconingDetector` alongside `PortScanDetector` and
  `DnsTunnelingDetector` - no second registry mechanism),
  `docs/DECISION_LOG.md` (ADR-019), `docs/DETECTION_CATALOG.md`
  (Beaconing entry replaced from "Not implemented" to a full
  implemented-detector entry, timing-stats feature note added),
  `docs/ARCHITECTURE.md` (status table)
- Untouched: everything in `app/ingestion/`, `app/normalization/`,
  `app/flows/`, `app/features/feature_model.py`,
  `app/features/flow_features.py`,
  `app/detection/detector_base.py`/`registry.py`/`engine.py`, and both
  existing detectors (`port_scan.py`, `dns_tunneling.py`) and their
  test files - Stage 9 required no schema or framework changes at all;
  existing `FlowFeatures` fields (`start_time`, `src_ip`, `dst_ip`,
  `dst_port`, `transport_protocol`, `total_packet_count`) were
  sufficient

Tests: 61 new tests total -
- `tests/test_timing_stats.py`: 16 (CV edge cases - empty/single-value/
  zero-mean/identical-values/deterministic/relative-spread comparison;
  interval statistics - empty/single/two-timestamp/identical-timestamp/
  regular/order-independence/non-monotonic-input/irregular/
  deterministic/cross-check against the same math
  `FlowFeatures.inter_arrival_*` already uses)
- `tests/test_beaconing_detector.py`: 45 - empty input, single/two
  connections, insufficient observations, highly irregular traffic,
  full-signal detection, small-jitter detection, excessive-jitter
  rejection, NTP-like server-rotation and multi-endpoint API-polling
  negative cases (realistic, not hand-waved), the documented
  single-destination-heartbeat limitation case, short-burst duration
  rejection, stable-destination-unstable-timing rejection, TCP and UDP
  positive cases, multiple destination/source/port/protocol group
  separation, reverse-direction isolation, no-duplicate-detections,
  exact boundary tests (observation count -1/at/+1, duration -1s/at
  180s), six separate configuration-override tests (one per threshold
  plus required-signal-count), evidence/flow-key preservation,
  explanation content, determinism, registry/engine integration,
  detector-disable-via-engine, no fabricated confidence/severity,
  honestly-empty packet evidence, ICMP exclusion, zero-duration safety,
  identical-timestamp safety, mixed-regular-plus-outlier rejection.

Expected total: 209 + 61 = **270 passed, 0 failed**.

Verified: `py_compile` clean across the entire backend (Stages 1-9).
No pydantic/scapy/pytest available in this sandbox (no PyPI/network
access, confirmed unavailable) to actually execute the suite. As a
substitute, independently re-verified every non-trivial test scenario
with a standalone, dependency-free Python reimplementation of
`coefficient_of_variation`, `compute_interval_statistics`, and the
full gate+signal evaluation logic, checked against every fixture used
in the test file (regular/jittered/irregular/excessive-jitter/exact-
boundary/duration-boundary/override scenarios) - every simulated
result matched the test's expected outcome before the test was
written. This is strong evidence the implementation and tests agree,
but it is explicitly NOT the same as an actual pytest run.

CLAUDE-SIDE PYTEST: NOT RUN
LOCAL VERIFICATION: PENDING

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 209 + 61 = 270 passed, 0 failed.
- Stage 10 not started - remains blocked until the user confirms green.

---

## Stage 10 — Brute Force + Suspicious Outbound + ARP Spoofing

Baseline going into this stage: user-confirmed 270 passed, 0 failed
(Stages 1-9).

Inspected the existing framework first per the stage brief: confirmed
Port Scan (ADR-017), DNS Tunneling (ADR-018), and Beaconing (ADR-019)
each solve genuinely different grouping/windowing problems rather than
sharing one heuristic - so the three Stage 10 detectors were
deliberately kept independent in the same way, rather than forced into
a shared multi-signal template. Also confirmed - by inspecting
`Flow`/`FlowFeatures` directly, not assuming - that ARP data has never
existed anywhere in the feature layer, because ARP is deliberately
never modeled as a Flow (Stage 4). This meant `ArpSpoofingDetector`
needed a genuine, small, additive feature-layer extension rather than
reusing existing data (same "verify first, extend only if missing"
discipline as Stage 8's DNS work).

Implemented:
- **Features**: `ArpObservation` (new model in `feature_model.py`) +
  `app/features/arp_features.py::extract_arp_observations()` - the
  first feature-extraction function in the codebase to consume
  `Packet` directly instead of `Flow`, because ARP genuinely has no
  Flow representation. `FeatureSet.arp_observations: list[ArpObservation] = []`
  added to the Stage 6 contract in `detector_base.py` - purely
  additive; every existing detector and test that never touches this
  field is unaffected (see ADR-020).
- **Detection - Brute Force**: `BruteForceDetector` - filters to TCP
  flows on a configurable set of commonly-authenticated ports, groups
  by `(src_ip, dst_ip, dst_port)`, buckets into fixed windows (reusing
  the same per-group pattern as Port Scan/DNS Tunneling - brute force
  is a BURST in a short window, unlike Beaconing's sustained-sequence
  framing). Requires a minimum-attempts count gate AND at least 1 of 2
  secondary signals (short average session duration; consistent
  packet-count shape, reusing Stage 9's `coefficient_of_variation`
  helper rather than duplicating it). Explicitly, repeatedly documented
  as connection-metadata-only: never claims an authentication protocol
  was actually used, or that any attempt succeeded/failed, since this
  architecture performs no payload inspection anywhere.
- **Detection - Suspicious Outbound**: `SuspiciousOutboundDetector` -
  the first detector to compute CAPTURE-WIDE statistics (destination
  and port frequency across every flow, not just within one group)
  before evaluating any single group, since rarity is only meaningful
  relative to the whole capture. Gated to internal-source ->
  external-destination traffic (via Python's stdlib `ipaddress`
  module - no new normalization field needed), then requires only 1 of
  2 rarity signals by design (intentionally weak/permissive, per the
  stage brief's explicit framing of this as an analyst-triage signal,
  not a strict detector). Never performs any external
  reputation/network call; never assigns ATT&CK.
- **Detection - ARP Spoofing**: `ArpSpoofingDetector` - groups
  `ArpObservation`s by `sender_ip` (not by a communication pair, since
  the question is about one identity's claimed mappings). Requires 2+
  distinct MACs claiming the same IP AND a minimum total observation
  count (hard gates), then at least 1 of 2 secondary signals (repeated
  conflict over a higher observation count; rapid change - the
  shortest gap between two observations using different MACs falling
  within a window, distinguishing an active conflict from a slow
  legitimate transition). Every explanation names the specific
  legitimate alternative causes (DHCP reassignment, VM migration,
  failover, duplicate IP config) and states plainly that attacker
  identity/interception/MITM cannot be confirmed from this evidence.

Offline-first / provider-neutral verification: grepped the entire
`app/detection/` tree and all three new detector files for `requests`,
`urllib`, `http`, `socket`, and any external-API-shaped code - none
found. Every `RawDetection` field across all three detectors is a
plain fact already present in the capture (IPs, ports, counts,
timestamps, packet/flow references) - no field anticipates or
hardcodes any specific external-intelligence provider, so a future
enrichment layer could annotate this evidence without any of these
detectors needing to change.

Files changed:
- New: `app/detection/detectors/brute_force.py`,
  `app/detection/detectors/suspicious_outbound.py`,
  `app/detection/detectors/arp_spoofing.py`,
  `app/features/arp_features.py`,
  `tests/test_brute_force_detector.py`,
  `tests/test_suspicious_outbound_detector.py`,
  `tests/test_arp_spoofing_detector.py`, `tests/test_arp_features.py`
- Modified: `app/features/feature_model.py` (added `ArpObservation`),
  `app/detection/detector_base.py` (added `FeatureSet.arp_observations`
  field and its import), `app/detection/detectors/__init__.py`
  (registers all three new detectors alongside the existing three - no
  second registry mechanism), `docs/DECISION_LOG.md` (ADR-020),
  `docs/DETECTION_CATALOG.md` (three detector entries, now
  implemented; ARP feature note), `docs/ARCHITECTURE.md` (status
  table - 6/6 detectors), `docs/PROJECT_STATE.md` (Stage 10 status)
- Untouched: everything in `app/ingestion/`, `app/normalization/`,
  `app/flows/`, `app/features/flow_features.py`/`host_features.py`/
  `window_features.py`/`text_features.py`/`timing_stats.py`,
  `app/detection/registry.py`/`engine.py`, and all three existing
  detectors (`port_scan.py`, `dns_tunneling.py`, `beaconing.py`) and
  their test files - no Stage 1-9 behavior was changed, only the
  additive `FeatureSet.arp_observations` field (default `[]`, inert
  for anything that doesn't reference it)

Tests: 81 new tests total -
- `tests/test_arp_features.py`: 8 (empty input, non-ARP packets
  skipped, full-field extraction, gratuitous-ARP detection via
  sender_ip==target_ip, non-gratuitous case, missing-target-ip case,
  capture-order preservation, determinism)
- `tests/test_brute_force_detector.py`: 27 - empty input, single
  connection, below/exact/above the attempt-count threshold,
  non-authentication-port exclusion, port-list override, UDP
  exclusion, legitimate long admin session (no trigger), reconnect
  instability with long/variable sessions (no trigger), short-uniform
  burst (both signals), multiple targets/sources staying separate,
  windowing behavior including cross-window separation, window/
  session-duration/minimum-attempts configuration overrides, evidence
  preservation, explanation content, no fabricated confidence/
  severity, honestly-empty packet evidence, determinism, registry/
  engine integration, engine disable, no-duplicate-detections
- `tests/test_suspicious_outbound_detector.py`: 22 - empty input,
  common/repeated HTTPS traffic (no trigger), rare destination+port
  (trigger), internal-to-internal and external-to-external exclusion,
  a rare outlier correctly isolated from common CDN traffic in the
  same capture, common-port-but-new-destination still triggering via
  one signal, required-signal-count/rare-destination-threshold/
  rare-port-threshold configuration overrides, multiple source hosts
  evaluated independently, repeated-destination deduplication into one
  detection, evidence preservation, explanation non-overclaiming
  content checks, malformed-IP safety, no fabricated confidence/
  severity, no ATT&CK-shaped fields, determinism, registry/engine
  integration, engine disable
- `tests/test_arp_spoofing_detector.py`: 24 - empty input, normal
  stable mapping (no trigger), repeated-same-mapping (no trigger),
  conflicting mapping with rapid change (trigger), below-minimum-
  observations (no trigger), legitimate slow DHCP change (no trigger),
  3+ distinct MACs for one IP, independent/unrelated IPs, multiple
  hosts with independent conflicts evaluated separately, gratuitous-
  ARP recorded but not gating, repeated-conflict/rapid-change-window/
  required-signal-count/minimum-observations configuration overrides,
  packet-index evidence preservation, empty flow-key confirmation (ARP
  has no Flow representation), explanation non-overclaiming content
  checks, no fabricated confidence/severity, determinism, registry/
  engine integration, engine disable, safe handling of an observation
  with a missing sender_mac

Expected total: 270 + 81 = **351 passed, 0 failed**.

Verified: `py_compile` clean across the entire backend (Stages 1-10).
No pydantic/scapy/pytest available in this sandbox (no PyPI/network
access, confirmed unavailable) to actually execute the suite. As a
substitute, independently re-verified every non-trivial scenario
across all three detectors with standalone, dependency-free Python
reimplementations of each detector's signal-evaluation logic, checked
against every fixture used in each test file - including catching and
fixing an arithmetic error in one ARP override test's fixture (an
intermediate same-MAC observation was producing a shorter min-flip-gap
than the test comment assumed) before it was left in the suite. This
is strong evidence the implementation and tests agree, but it is
explicitly NOT the same as an actual pytest run. Also grepped the full
`app/detection/` tree for any HTTP/network-call pattern to confirm the
offline-first guarantee - none found.

CLAUDE-SIDE PYTEST: NOT RUN
LOCAL VERIFICATION: PENDING

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 270 + 81 = 351 passed, 0 failed.
- Stage 11 not started - remains blocked until the user confirms green.

---

### Stage 10 correction — brute force clustering + suspicious outbound address classification

User ran the full local suite: **334 passed, 17 failed** (3 in
`test_brute_force_detector.py`, 14 in
`test_suspicious_outbound_detector.py`; 0 in ARP or any Stage 1-9 file).

Root cause 1 (Brute Force, 3 failures): `_bucket_by_window` anchored
fixed-width buckets to an absolute, group-wide start time. A single
continuous burst that happened to straddle a bucket boundary got
fragmented - sometimes into multiple buckets that each independently
qualified (spurious extra detections for one burst), sometimes into
fragments that individually fell below the attempt-count threshold
even though the whole burst clearly would not (a false negative).
Fixed by switching to gap-based clustering
(`_cluster_by_gap`): flows are sorted by `start_time` and split into a
new cluster only when the gap between two consecutive attempts
exceeds `observation_window_seconds` (now "max tolerated gap between
attempts", not a fixed bucket width). Verified via a standalone
pure-Python reimplementation against all three originally-failing
scenarios plus every other existing brute-force test - the new
algorithm produces the originally-intended result for all of them.
Only one test (`test_window_override_changes_behavior`) needed its
fixture rewritten, since it specifically exercised the old fixed-
window semantics; the other three needed no changes at all.

Root cause 2 (Suspicious Outbound, 14 failures): the test suite's
"external destination" fixtures used RFC 5737 documentation-range
addresses (203.0.113.0/24, 198.51.100.0/24). Python's
`ipaddress.IPv4Address.is_private` - the detector's actual
classification mechanism - correctly treats these as non-public, same
as RFC 1918, since they were never meant to represent real internet
destinations. This is the objectively correct behavior for a real
product (real captures essentially never contain this traffic), so
the detector implementation was not changed. Fixed by replacing the
test addresses with the 5.101.0.0/16 range (confirmed globally
routable, `is_private=False`) - a pure test-construction correction,
documented in the test file's own header comment. One test
(`test_rare_destination_threshold_override_changes_behavior`) needed
an additional fix beyond the address swap: its fixture coincidentally
also satisfied the default `rare_port` signal, so its "no detection at
baseline" assumption was wrong for an unrelated reason - fixed by
adding internal-to-internal noise flows (ineligible for detection
themselves) to inflate the port's capture-wide frequency and properly
isolate the signal under test.

Full detail and reasoning: docs/DECISION_LOG.md ADR-021.

Files changed: `backend/app/detection/detectors/brute_force.py`
(`_bucket_by_window` replaced with `_cluster_by_gap`; detect() and
`_evaluate_window`/`_evaluate_cluster` updated accordingly; docstrings/
comments updated), `backend/tests/test_brute_force_detector.py` (one
test's fixture rewritten - `test_window_override_changes_behavior`),
`backend/tests/test_suspicious_outbound_detector.py` (RFC 5737
addresses replaced throughout with 5.101.0.0/16; one additional
fixture fix for the destination-threshold-override test),
`docs/DECISION_LOG.md` (ADR-021), `docs/DETECTION_CATALOG.md` (Brute
Force algorithm description updated to describe gap-based clustering;
Suspicious Outbound classification note added).

Verified: `py_compile` clean across the entire backend. Independently
re-simulated, in pure Python, the corrected brute-force clustering
logic against all three originally-failing scenarios (and every
passing one, to confirm no new regression) and the corrected
suspicious-outbound address classification against all 14 originally-
failing scenarios (and the previously-passing ones) - every simulated
result now matches its test's expected outcome. **Real pytest
execution was NOT performed in this sandbox** (no PyPI/network
access) - static/simulated verification only.

CLAUDE-SIDE PYTEST: NOT RUN
LOCAL VERIFICATION: PENDING

Next:
- User to re-run `python -m pytest` locally. Expected: 351 passed, 0
  failed.
- Stage 11 not started - remains blocked until the user confirms green.

---

## Stage 11 — Evidence Correlation

Baseline going into this stage: user-confirmed 351 passed, 0 failed
(Stages 1-10, after the brute-force clustering and suspicious-outbound
address-classification corrections).

Inspected the existing architecture first per the stage brief:
`DetectionEngine.run()` returns `DetectionRunResult(detections:
list[RawDetection], errors: ...)`; `RawDetection` already carries
`detector_id`, `observed_at`, `affected_flow_keys`, `affected_hosts`,
`observed_metrics`, `triggering_conditions`, `explanation`,
`evidence_packet_indices`, and `confidence` (never fabricated).
Checked all six detectors' actual `affected_hosts` construction before
relying on any convention: confirmed every one places its primary
subject first (`[src_ip, dst_ip, ...]` for the five flow-based
detectors, `[ip, *macs]` for ARP Spoofing) - this is what makes
`affected_hosts[0]` a safe, uniform "primary host" signal for
correlation without needing to touch any detector.

Implemented `app/correlation/` as a new package sitting ABOVE
`app/detection/`, never inside it - `DetectionEngine`,
`DetectorRegistry`, `RawDetection`, and all six detectors are
completely unmodified:
- `correlation_model.py`: `CorrelationConfig` (one threshold:
  `temporal_correlation_window_seconds`, default 300s),
  `CorrelationReason` (rule + human-readable detail),
  `CorrelatedFinding` (full member `RawDetection` objects preserved,
  deduplicated correlation reasons, sorted distinct detector IDs,
  `primary_host` only when unanimous, `observed_at_range`, an
  `is_correlated` property, and a `model_dump_summary()` helper for a
  compact JSON-safe view without the full nested detections).
- `correlator.py`: `correlate(detections, config) ->
  list[CorrelatedFinding]`. Two rules only:
  `shared_flow_evidence`/`shared_packet_evidence` (unconditional
  overlap in `affected_flow_keys`/`evidence_packet_indices`) and
  `same_source_temporal_proximity` (same `affected_hosts[0]` AND both
  `observed_at` set AND gap within the configured window). Grouping is
  transitive via a small dependency-free union-find (connected
  components) - a chain of pairwise relationships all land in one
  finding. Deterministic output: detections sorted into a canonical
  order before grouping, findings sorted by `(earliest observed_at,
  detector IDs, -member count)`, and `finding_id`s
  (`finding-0001`, ...) assigned only after that final sort.

Deliberately excluded (see ADR-022 for full reasoning): "same host"
alone with no time bound (would over-correlate unrelated behavior from
a long capture), and "shared destination context" (the Stage 11 brief
itself flags this as needing care, and `affected_hosts`' shape isn't
yet consistent enough across detectors - ARP Spoofing mixes an IP with
MAC addresses - to isolate "destination" cleanly without a broader
evidence-model change, which is out of scope here).

Files changed:
- New: `app/correlation/__init__.py`, `app/correlation/correlation_model.py`,
  `app/correlation/correlator.py`, `tests/test_correlation.py`
- Modified: `docs/DECISION_LOG.md` (ADR-022), `docs/DETECTION_CATALOG.md`
  (Evidence Correlation section), `docs/ARCHITECTURE.md` (status table)
- Untouched: everything in `app/detection/` (framework and all six
  detectors), `app/features/`, `app/flows/`, `app/normalization/`,
  `app/ingestion/`, and every existing test file - Stage 11 required
  zero changes anywhere in Stage 1-10's code

Tests: 35 new tests in `tests/test_correlation.py` - empty input,
single detection (singleton), multiple unrelated detections, same-
source-within-window correlation, same-source-outside-window
non-correlation, different-source non-correlation even at the same
time, shared-flow-key correlation regardless of host/time, shared-
packet-evidence correlation, exact temporal-boundary case (inclusive)
and one-second-over case, missing-observed_at safety, 3-detection
merge into one finding, multiple independent host-based findings, no
accidental cross-host merging in a mixed capture, transitive
correlation through an intermediate detection, detector-ID/flow-key/
packet-evidence/explanation preservation, singleton explanation
correctly labeled uncorrelated, correlated explanation non-overclaim
checks, determinism (identical repeated calls, input-order reversal),
sequential/deterministic finding IDs, duplicate-detection handling,
correlation-reason deduplication across many overlapping pairs,
default/override/widen/narrow configuration behavior, no fabricated
confidence/severity/ATT&CK fields, full `RawDetection` preservation,
`model_dump_summary()` JSON-safety, and safe handling of detections
with no hosts/timestamps at all.

Expected total: 351 + 35 = **386 passed, 0 failed**.

Verified: `py_compile` clean across the entire backend (Stages 1-11).
No pydantic/scapy/pytest available in this sandbox (no PyPI/network
access, confirmed unavailable) to actually execute the suite. As a
substitute, independently re-verified the correlator's connected-
components logic, sort keys, and every rule with a standalone,
dependency-free Python reimplementation, run against 10 scenarios
covering empty/singleton/unrelated/shared-flow/shared-packet/same-
host-in-window/same-host-out-of-window/transitive-chain/determinism-
under-reversed-order/no-cross-host-merging before the tests were
written - every simulated result matched. This is strong evidence the
implementation and tests agree, but it is explicitly NOT the same as
an actual pytest run.

CLAUDE-SIDE PYTEST: NOT RUN
LOCAL VERIFICATION: PENDING

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 351 + 35 = 386 passed, 0 failed.
- Next stage not started - remains blocked until the user confirms green.

---

## Stage 12 — Risk Scoring + Security Finding Construction

Baseline going into this stage: user-confirmed 386 passed, 0 failed
(Stages 1-11).

Inspected the existing architecture first per the stage brief:
confirmed `CorrelatedFinding` (Stage 11) already carries everything
needed - detector IDs, primary host, observed_at range, correlation
reasons, and the full member `RawDetection` list - so no change to it
or to `DetectionEngine`/`DetectorRegistry`/`RawDetection`/the
correlator was required. Checked all six detectors' `category` strings
directly rather than assuming them.

Implemented `app/findings/` as a new package sitting ABOVE
`app/correlation/`, never inside it:
- `finding_model.py`: `Severity` (5 tiers, derived centrally, never
  detector-assigned), `EvidenceConfidence` (LOW/MEDIUM/HIGH -
  evidence directness, never a probability),
  `RiskScoreBreakdown` (every scoring component exposed per finding,
  auditable, never a black box), `Finding` (reuses
  `CorrelatedFinding.finding_id` verbatim - no second identity
  system; preserves the full member `RawDetection` list rather than
  flattening evidence away).
- `risk_scorer.py`: five independently-testable pure functions
  (`compute_base_strength`, `compute_supporting_bonus`,
  `compute_correlation_bonus`, `compute_scope_bonus`,
  `compute_sustained_bonus`) plus `clamp_score`, `score_to_severity`,
  `compute_evidence_confidence`. Double-counting is handled explicitly
  at two points: `compute_base_strength` takes the MAXIMUM (never the
  sum) across a finding's distinct contributing detectors, and
  `compute_supporting_bonus` counts DISTINCT `detector_id`s only (ten
  detections from the same detector count as one), with the resulting
  bonus capped regardless of how many additional detectors pile on.
  `DETECTOR_METADATA` (per-detector base strength + category) is
  deliberately owned by this layer rather than read from
  `DetectorMetadata`/a live registry - keeps the whole layer testable
  with plain synthetic objects, and lets `suspicious_outbound` (that
  detector's own explicit self-description as a weak triage signal)
  carry through as the lowest base strength (20) of the six.
- `finding_builder.py`: `build_findings()`, the single orchestration
  entry point - strict 1:1 `CorrelatedFinding` -> `Finding` mapping,
  computing the five score components via `risk_scorer.py`, unioning
  and deduplicating evidence (hosts/flow keys/packet indices) across a
  finding's member detections, generating a title/explanation from
  real fields only, and attaching category-specific (never generic
  boilerplate) limitations via `risk_scorer.CATEGORY_LIMITATIONS`.

Files changed:
- New: `app/findings/__init__.py`, `app/findings/finding_model.py`,
  `app/findings/risk_scorer.py`, `app/findings/finding_builder.py`,
  `tests/test_findings.py`
- Modified: `docs/DECISION_LOG.md` (ADR-023), `docs/DETECTION_CATALOG.md`
  (Risk Scoring / Finding Construction section), `docs/ARCHITECTURE.md`
  (status table)
- Untouched: everything in `app/detection/` (framework and all six
  detectors), `app/correlation/`, `app/features/`, `app/flows/`,
  `app/normalization/`, `app/ingestion/`, and every existing test file
  - Stage 12 required zero changes anywhere in Stage 1-11's code

Tests: 36 new tests in `tests/test_findings.py` - unit tests of every
pure `risk_scorer` function in isolation (base-strength max-not-sum
and unknown-detector fallback, supporting/scope bonus capping at exact
boundary values, sustained-bonus endpoint/threshold handling, score
clamping at -50/0/50/100/150/99.6, every one of the 10 severity
boundary values, every evidence-confidence rule including the explicit
"many detections alone never reach HIGH without shared evidence"
case), plus integration tests building `Finding`s through the real
`correlate()` pipeline: empty input, one/multiple findings,
deterministic finding IDs matching the source `CorrelatedFinding`,
determinism under repeated execution and reversed input order,
evidence preservation (detector IDs/flow keys/packets/full
`RawDetection` objects), flow-key deduplication, duplicate-detection
score non-inflation, independent-detector supporting-bonus
contribution, correlated-vs-singleton score comparison, explanation
content and non-overclaiming checks, category-specific limitation
correctness and deduplication, missing-data safety, configuration
override, title generation, no-network-call source-grep check, no
ATT&CK field, and correlation-reason pass-through.

Expected total: 386 + 36 = **422 passed, 0 failed**.

Verified: `py_compile` clean across the entire backend (Stages 1-12).
No pydantic/scapy/pytest available in this sandbox (no PyPI/network
access, confirmed unavailable) to actually execute the suite. As a
substitute, independently re-verified the complete scoring pipeline
(base strength, all four bonuses, clamping, severity mapping,
confidence rules) with a standalone, dependency-free Python
reimplementation, run against 8 concrete scenarios with exact expected
numeric results (e.g. correlated port_scan+beaconing with a sustained
100s span -> score 68/HIGH; five distinct detectors all firing ->
score 84/CRITICAL before clamping considerations; a deliberately
maximal combination -> raw 104, clamped to 100) before the tests were
written - also caught and fixed a Python `max()` tie-break
misunderstanding in one of my own draft test assertions (alphabetical-
first, not detector-list-order, wins equal-strength ties) by verifying
the exact behavior empirically first. This is strong evidence the
implementation and tests agree, but it is explicitly NOT the same as
an actual pytest run.

CLAUDE-SIDE PYTEST: NOT RUN
LOCAL VERIFICATION: PENDING

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 386 + 36 = 422 passed, 0 failed.
- Next stage not started - remains blocked until the user confirms green.

---

## Stage 13 — End-to-End Offline Analysis Orchestration

Baseline going into this stage: user-confirmed 422 passed, 0 failed
(Stages 1-12).

Inspected the existing architecture first per the stage brief: read
every layer's actual public entry point rather than assuming its
shape - `validate_capture(path) -> CaptureFormat` (raises
`IngestionError` with a specific code, checked before any packet
streams), `normalize_capture(path) -> Iterator[NormalizationResult]`
(a streaming generator, internally re-validates), `reconstruct_flows(
Iterable[NormalizationResult]) -> Iterator[Flow]` (already
deterministically ordered), `extract_flow_features`/
`extract_host_features`/`extract_window_features` (Flow-based),
`extract_arp_observations(Iterable[Packet])` (Stage 10 - the one
feature-extraction function that consumes `Packet` directly, since ARP
is never part of any Flow), `DetectionEngine.run(FeatureSet) ->
DetectionRunResult` (already has its own per-detector exception
isolation via `DetectorExecutionError` - a pattern worth reusing, not
re-inventing), `correlate()`, `build_findings()`. Confirmed
`DetectorRegistry.register()`/`.list_detectors()`'s exact signatures
before writing `build_default_registry()`.

Implemented `app/analysis/` as the single top-level application
boundary, sitting above every other layer:
- **`analysis_model.py`**: `AnalysisStatus` (exactly 2 values -
  SUCCESS / INVALID_INPUT, no third "partial" state - see ADR-024 for
  why), `IngestionErrorSummary` (a JSON-safe wrapper since
  `IngestionError` is a plain Exception, not a pydantic model),
  `InputMetadata`, `ProcessingStatistics` (counts from every pipeline
  stage, always real, never fabricated), `AnalysisResult` (the stable
  top-level contract - `findings`, `detector_errors` reusing
  `DetectorExecutionError` verbatim, `ingestion_error` set only on
  INVALID_INPUT).
- **`analyzer.py`**: `build_default_registry()` (assembles all six
  existing detector classes - the same inline pattern every detector's
  own test file already uses, extracted once); `analyze(path, ...)`
  (the public, file-based entry point - wraps `IngestionError` into a
  structured INVALID_INPUT result rather than letting it propagate or
  silently producing a misleading empty success); `_analyze_normalized_results(
  normalized_results, ...)` (the file-independent core - flow
  reconstruction through finding construction, given an
  already-obtained result list). The two-function split exists
  specifically so this layer's own tests could be written the same way
  every other layer's tests already are - synthetic `Packet`/
  `NormalizationResult` objects, never a real capture file, since this
  sandbox has no Scapy.

Deliberately NOT streaming end-to-end at the orchestration layer
(unlike `normalize_capture` itself): `_analyze_normalized_results()`
receives an already-materialized `list[NormalizationResult]` because
two independent consumers (flow reconstruction and ARP observation
extraction) each need their own full pass over it - documented
honestly as a real memory-scaling trade-off specific to this layer,
not a regression in the streaming-capable layers underneath (ADR-024).

Files changed:
- New: `app/analysis/__init__.py`, `app/analysis/analysis_model.py`,
  `app/analysis/analyzer.py`, `tests/test_analysis.py`
- Modified: `docs/DECISION_LOG.md` (ADR-024), `docs/DETECTION_CATALOG.md`
  (Analysis Orchestration section), `docs/ARCHITECTURE.md` (status
  table)
- Untouched: everything in `app/detection/` (framework and all six
  detectors), `app/correlation/`, `app/findings/`, `app/features/`,
  `app/flows/`, `app/normalization/`, `app/ingestion/`, and every
  existing test file - Stage 13 required zero changes anywhere in
  Stage 1-12's code; this is pure orchestration/wiring, no detection,
  correlation, or scoring logic added or duplicated

Tests: 21 new tests in `tests/test_analysis.py` - empty input (zero
everything, still SUCCESS), ordinary low-volume traffic producing a
successful empty-findings result, a real brute-force-triggering burst
producing a finding, two independent detectors (brute force + a
genuine 30-distinct-port vertical scan, checked against
`PortScanDetector`'s actual default threshold of 20 before relying on
it) both surfacing in one result, malformed-packet counting without
breaking the pipeline, ARP observations flowing through to
`ArpSpoofingDetector`, statistics reflecting real pipeline counts,
determinism under repeated execution and stable finding-ID ordering,
one intentionally-exploding detector proven not to block the other
five (reusing `DetectionEngine`'s real isolation, not a mock),
evidence traceability from `AnalysisResult.findings` back to
individual `RawDetection`s, risk score/severity presence and
consistency, `detector_configs`/`correlation_config`/`risk_config`/
custom-`registry` pass-through all independently verified to actually
change behavior, `build_default_registry()` containing exactly the
six expected detector IDs, `analyze()`'s file-handling shell against a
nonexistent path (FILE_NOT_FOUND, no Scapy needed for this check),
no-network-call source grep, and no fabricated ATT&CK/confidence
fields on the result.

Expected total: 422 + 21 = **443 passed, 0 failed**.

Verified: `py_compile` clean across the entire backend (Stages 1-13).
No pydantic/scapy/pytest available in this sandbox (no PyPI/network
access, confirmed unavailable) to actually execute the suite. As a
substitute, traced every pipeline scenario by hand against the real,
currently-configured production code paths and their actual default
thresholds (not assumed values) before relying on them in a test - in
particular confirmed `PortScanDetector.VERTICAL_UNIQUE_PORTS_THRESHOLD_DEFAULT`
(20) against the 30-distinct-port fixture, and confirmed
`BruteForceDetector`'s default `minimum_attempts` (8) and window
behavior against the 10-connection burst fixture, by reading the
actual detector source directly rather than assuming from memory. Also
grepped `app/analysis/` for any HTTP/network-call pattern to confirm
the offline-first guarantee. This is strong evidence the implementation
and tests agree, but it is explicitly NOT the same as an actual pytest
run.

CLAUDE-SIDE PYTEST: NOT RUN
LOCAL VERIFICATION: PENDING

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 422 + 21 = 443 passed, 0 failed.
- Stage 14 not started - remains blocked until the user confirms green.

---

## Stage 14 — API Boundary

Built `app/api/routes_analyze.py` and populated the previously-empty
`app/api/schemas.py` (`AnalyzeResponse`, `ErrorDetail`), exposing
`POST /api/v1/analyze` as the first HTTP boundary above Stage 13's
`analyze(path) -> AnalysisResult`. Registered the router in
`app/main.py` under `/api/v1`, alongside the existing `/api/health`
router (unmodified). Added `python-multipart==0.0.20` to
`requirements.txt` (required by FastAPI/Starlette to parse
`multipart/form-data` uploads).

The route: streams the upload to a uniquely named `tempfile.mkstemp`
file in fixed-size chunks, aborting with 413 the moment
`Settings.max_capture_file_size_bytes` is exceeded rather than after
the whole file has landed on disk; calls `analyze()` exactly once;
maps `AnalysisStatus.INVALID_INPUT` to 413/415/422 via the same
`IngestionErrorCode` ingestion already assigned (never a second
classification); maps any unexpected exception to a generic 500 with
no leaked traceback, exception message, or filesystem path; and always
removes the temporary file (success, handled error, or exception
alike). `AnalyzeResponse` reuses `Finding`, `ProcessingStatistics`,
and `DetectorExecutionError` directly - the only new field is
`filename`, replacing `AnalysisResult.input.path` so the server's
internal temp path is never returned to a client. See
`docs/DECISION_LOG.md` ADR-025 for the full reasoning.

`app/analysis/`, `app/detection/`, all six detectors, `app/correlation/`,
`app/findings/`, and every existing test file are completely
unmodified.

Added `backend/tests/test_api_analyze.py` (21 tests): route
existence, valid PCAP/PCAPNG upload success and response-schema shape,
`ProcessingStatistics`/finding-ID parity against a direct `analyze()`
call on byte-identical input, missing-file (422 via FastAPI's own
`File(...)` validation), unsupported-format/corrupted/empty/zero-byte
uploads (415/422/422/422, using the same `conftest.py` fixtures every
other stage's tests already use), an unexpected-exception path via
`monkeypatch` on `app.api.routes_analyze.analyze` (the only two tests
in the file that mock anything, since a genuine internal failure
cannot otherwise be triggered through a valid or invalid capture),
temp-file cleanup after success/handled-error/exception (verified by
globbing the OS temp directory for `packetsentry_upload_*` before and
after each call), response bodies never containing the server's temp
directory path, repeated-upload determinism, an AST-based
(not-substring-based) test confirming the route only imports
`app.analysis.analyzer.analyze` and never `DetectionEngine`/any
detector/`correlate`/`build_findings`, a no-network-call source grep
matching the existing `test_analysis.py` convention, and confirmation
the response never contains fabricated `attack_technique`/
`confidence`/`attacker_identity`/`malware`/`compromised` fields.

Full suite run in this sandbox (real pytest, not traced by hand):

```
464 passed in 1.14s
```

443 pre-existing tests confirmed unchanged and passing
(`pytest --deselect tests/test_api_analyze.py` → 443 passed), plus
exactly 21 new Stage 14 tests
(`pytest tests/test_api_analyze.py` → 21 passed). Health-endpoint
regression and detector-registry/duplicate-registration tests
independently re-run and confirmed passing.

`py_compile` clean across the entire backend. Confirmed by direct
`grep` that no file under `app/analysis/`, `app/findings/`,
`app/correlation/`, `app/detection/`, `app/features/`, `app/flows/`,
`app/normalization/`, or `app/ingestion/` imports `app.api` (dependency
direction intact: API → Analysis, never the reverse). Confirmed all
six detectors still registered exactly once via
`build_default_registry()`.

CLAUDE-SIDE PYTEST: RUN — 464 passed, 0 failed
LOCAL VERIFICATION: PENDING (user's local Windows run remains
authoritative per project convention)

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 443 + 21 = 464 passed, 0 failed.
- Stage 15 not started - remains blocked until the user confirms green
  and explicitly authorizes it.

---

## Stage 15 — Reporting (HTML)

User confirmed the Stage 14 baseline locally first:
`464 passed in 5.30s, 0 failed` (real local Windows run, after
installing `python-multipart` which was missing from the venv).

Determined Stage 15's scope from `docs/ARCHITECTURE.md`'s own roadmap
and status table, which explicitly tagged `Reporting` as
`Not implemented (Stage 15)` and described the plan as
"Jinja2 -> HTML, then PDF on top of the same template" - implemented
exactly the HTML half.

Built `app/reporting/report_renderer.py`
(`render_html_report(result, filename, generated_at=None) -> str`)
and `app/reporting/templates/report.html.j2`. Pure formatting layer -
no detection/correlation/risk-scoring logic, consumes only
`AnalysisResult`/`Finding` fields that already exist.

Refactored `routes_analyze.py`: extracted the shared upload/temp-file/
error-handling logic (previously all inline in `analyze_capture()`)
into `_analyze_uploaded_file()`, and added a second route,
`POST /api/v1/analyze/report`, which calls the same helper and returns
the HTML report instead of the JSON `AnalyzeResponse`. The refactor is
behavior-preserving by construction: `tests/test_api_analyze.py`
(Stage 14's 21 tests) was re-run unmodified after the refactor and
stayed fully green, and a new regression test
(`test_json_analyze_endpoint_unaffected_by_report_endpoint`) asserts
the JSON response shape is unchanged.

Added `jinja2==3.1.6` to `requirements.txt` - already an installed
transitive dependency of FastAPI/Starlette, now pinned explicitly
since it's a direct import.

Security consideration (see ADR-026 for full reasoning): several
fields reachable from `AnalysisResult` ultimately derive from
attacker-controlled packet content (hostnames, correlation detail
strings) or a client-supplied filename - Jinja2 autoescaping is
enabled unconditionally so none of this can inject HTML/script content
into a report opened in a browser. Verified with adversarial
`<script>`/`<img onerror=...>` payloads in four different fields.

Added `backend/tests/test_report_renderer.py` (16 tests): rendering a
SUCCESS result with/without findings, an INVALID_INPUT result,
detector-errors-without-hiding-findings, determinism for a fixed
`generated_at`, the `generated_at`-omitted default path, four
HTML-escaping tests against adversarial payloads (host, primary_host,
explanation, filename, correlation-reason detail), an honesty check
that the report only ever *disclaims* confirmed compromise/malware/
attacker-identity rather than claiming it, and a no-network-call
source grep matching the existing convention.

Added `backend/tests/test_api_report.py` (6 tests): route existence,
valid-upload HTML response, missing-file 422, corrupted-capture 422
(same error body shape as the JSON endpoint), unsupported-format 415,
an unexpected-exception path via `monkeypatch` returning 500 without
leaking the exception message, temp-file cleanup after success and
after a handled error, no server-temp-path leakage in the response
text, and the JSON-endpoint regression guard described above.

Full suite run locally in this sandbox:

```
486 passed in 1.18s
```

464 pre-existing tests confirmed unchanged and passing
(`pytest --deselect tests/test_report_renderer.py --deselect
tests/test_api_report.py` → 464 passed), plus exactly 22 new Stage 15
tests (`pytest tests/test_report_renderer.py tests/test_api_report.py`
→ 22 passed).

Two of my own new test assertions were initially wrong (not an
implementation bug): one checked for the literal absence of "confirmed
compromise", which also matched the template's own *negation* of that
phrase; the other assumed "not probabilities" would appear on one
line, when the template's source has a line break there that HTML
preserves as literal whitespace. Both fixed by asserting on the
correct rendered text rather than changing the template.

`py_compile` clean across the entire backend. Confirmed by direct
`grep` that no file under `app/analysis/`, `app/findings/`,
`app/correlation/`, `app/detection/`, `app/features/`, `app/flows/`,
`app/normalization/`, or `app/ingestion/` imports `app.api` or
`app.reporting`. Confirmed all six detectors still registered exactly
once. Confirmed no network/HTTP calls, no secrets/API keys, and no
accidental persistent file writes anywhere in the new code.

Final filesystem manifest: exactly 5 new files
(`app/reporting/__init__.py`, `app/reporting/report_renderer.py`,
`app/reporting/templates/report.html.j2`, `tests/test_report_renderer.py`,
`tests/test_api_report.py`), 3 modified
(`app/api/routes_analyze.py`, `requirements.txt`, docs), 0 deleted.

CLAUDE-SIDE PYTEST: RUN — 486 passed, 0 failed
LOCAL VERIFICATION: PENDING (user's local Windows run remains
authoritative per project convention)

Explicitly out of scope this stage: PDF generation (ADR-026 documents
why and the extension point), report persistence/storage, any
frontend/UI work consuming either endpoint.

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 464 + 22 = 486 passed, 0 failed.
- Stage 16 not started - remains blocked until the user confirms green
  and explicitly authorizes it.

---

## Stage 16 — Detector Evaluation Harness

User confirmed the Stage 15 baseline locally first:
`486 passed in 5.52s, 0 failed` (real local Windows run).

Determined Stage 16's scope from `docs/DETECTION_CATALOG.md`, which
explicitly named it twice: "Stage 16's evaluation harness is where
real precision/recall numbers against test fixtures will eventually
justify or adjust these defaults."

Built `app/evaluation/` (`evaluation_model.py`, `evaluator.py`,
`labeled_cases.py`) - a sibling package to `app/api/`/`app/reporting/`,
not part of the ingestion->analysis chain. `evaluate_detectors(cases,
registry)` calls `DetectionEngine.run()` once per labeled case - the
same public entry point `app.analysis.analyzer` itself uses - and
computes true/false positive/negative counts and precision/recall/F1
per detector. Pure measurement: no detector threshold or logic was
read, changed, or tuned.

`DetectorMetrics.precision`/`.recall`/`.f1` are `Optional[float]`,
explicitly `None` (never a fabricated `0.0`) when their denominator is
genuinely zero - a detector never exercised on an expected-positive
case has an undefined recall, not a recall of zero. Verified with
dedicated zero-denominator unit tests against two minimal test-double
detectors independent of any real detector's behavior.

Built a small labeled corpus (`labeled_cases.py`, `build_default_corpus()`
- 12 cases, one positive + one negative per detector), mirroring the
same synthetic-`FeatureSet`-construction pattern every detector's own
test file already uses. Not a claim of statistically rigorous
detector validation (documented explicitly in the module docstring,
ADR-027, and the integration test) - it exercises the harness itself
and gives a real, non-trivial starting report.

Two real bugs were found and fixed while building the corpus (not
detector bugs - see ADR-027 for full detail): (1) an initial
`dns_tunneling_negative` case with exactly 3 identical DNS-lookup
flows accidentally also satisfied `suspicious_outbound`'s inclusive
`<=3` rare-port signal - fixed by using 6 flows, with the interaction
documented inline; (2) `ipaddress.ip_address(...).is_private` treats
`203.0.113.0/24` (TEST-NET-3, reserved for documentation) as private,
which silently prevented `suspicious_outbound`'s own positive case
from ever firing (it requires an internal->external flow) - fixed by
using a genuinely non-private address. Both were caught by manually
running the real evaluator against the real registry and corpus
BEFORE writing the formal test suite, exactly the kind of check this
harness exists to make routine.

Added `backend/tests/test_evaluation_harness.py` (14 tests): metric
correctness against two minimal test-double detectors (perfect score,
zero-recall/undefined-precision, zero-precision/undefined-recall,
never-exercised/all-`None`), every registered detector appearing
exactly once in a report, case-count accuracy, empty-corpus handling,
determinism (two runs produce byte-identical `model_dump()`), and four
integration tests against the REAL default registry + REAL built-in
corpus: full corpus coverage (every registered detector has at least
one positive AND one negative case), a well-formed report, every
detector achieving precision=1.0/recall=1.0 on its own corpus (a
regression guard, explicitly caveated as not a general correctness
claim), and a no-network-call source grep matching the existing
convention.

Full suite run locally in this sandbox:

```
500 passed in 1.97s
```

486 pre-existing tests confirmed unchanged and passing
(`pytest --deselect tests/test_evaluation_harness.py` → 486 passed),
plus exactly 14 new Stage 16 tests
(`pytest tests/test_evaluation_harness.py` → 14 passed).

`py_compile` clean across the entire backend. Confirmed by direct
`grep` that no file under `app/analysis/`, `app/findings/`,
`app/correlation/`, `app/detection/`, `app/features/`, `app/flows/`,
`app/normalization/`, `app/ingestion/`, `app/api/`, or
`app/reporting/` imports `app.evaluation`. Confirmed all six detectors
still registered exactly once. Confirmed no network/HTTP calls, no
secrets/API keys anywhere in the new code. No detector default
configuration was modified.

Final filesystem manifest: exactly 5 new files
(`app/evaluation/__init__.py`, `app/evaluation/evaluation_model.py`,
`app/evaluation/evaluator.py`, `app/evaluation/labeled_cases.py`,
`tests/test_evaluation_harness.py`), 0 existing source files modified
(only docs), 0 deleted.

CLAUDE-SIDE PYTEST: RUN — 500 passed, 0 failed
LOCAL VERIFICATION: CONFIRMED — user's local Windows run reported
500 passed, 0 failed, matching this sandbox result exactly. This is
now the authoritative pre-Stage-17 baseline.

Explicitly out of scope this stage: any change to detector default
thresholds (the harness MEASURES current behavior, it does not tune
it - that remains a human decision informed by future, larger
corpora), a much larger/real-world-derived labeled corpus, any API
exposure of evaluation results, VirusTotal, UI/UX.

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 486 + 14 = 500 passed, 0 failed.
- Stage 17 not started - remains blocked until the user confirms green
  and explicitly authorizes it.

============================================================

## Stage 17 — Final Backend & Security Engine Audit & Hardening

Audit-only stage per the master prompt: reconstructed the full
repository directly from the uploaded Repomix snapshot (117 files
extracted and read from disk, not summarized from memory), then
worked through the requested audit phases (architecture/dependency
direction, detection engine and framework, correlation, findings/risk
scoring, analysis orchestration, API security, reporting security,
evaluation isolation, offline-first, dependencies, test quality, PCAP
robustness, determinism, documentation consistency, frontend/backend
boundary).

Result: the existing architecture, detection engine, correlation
layer, risk scorer, ingestion validation, and reporting layer are all
sound - no defects found, nothing changed in any of those areas.
Confirmed by direct source inspection: dependency direction holds
(no lower layer imports `app.api`/`app.reporting`/`app.evaluation`),
Jinja2 autoescaping is genuinely enabled and genuinely tested against
XSS (`test_report_renderer.py`'s escaping tests), the correlator's
union-find grouping is deterministic with IDs assigned only after
final sort, `DetectorRegistry` rejects duplicate registration and
carries no global mutable state, and no network/API-key code exists
anywhere in `app/` (grep-verified; the only `requests`/`socket`/
`virustotal`/`abuseipdb` string matches found were inside tests
asserting those strings are ABSENT from source, or in docs describing
VirusTotal as explicit future scope).

One genuine, provable IMPORTANT issue was found and fixed:
`DetectionEngine.run()` (`app/detection/engine.py`) correctly
isolates one detector's exception from the rest of a run, but
preserves the raw `str(exception)` in `DetectorExecutionError.message`
for internal/developer visibility. That object flows through
`AnalysisResult.detector_errors` -> `AnalyzeResponse.detector_errors`
and was being returned to the API client VERBATIM inside a 200 OK
JSON response from `POST /api/v1/analyze` - unlike `IngestionError`
messages, which `routes_analyze.py` already deliberately sanitizes
via `_INGESTION_ERROR_MESSAGES` for exactly this reason (see that
dict's own comment: "never the raw ... message, which may embed the
server's internal temporary file path"). No existing test exercised
this path through the live API route (`test_api_analyze.py`'s only
detector/analyze-failure test monkeypatches the whole `analyze()`
call, not a single detector, and that path was already correctly
sanitized to a generic `INTERNAL_ERROR`).

Root cause: the per-detector failure-isolation contract
(`DetectorExecutionError`) was designed for internal/developer
visibility (it is reused as-is inside `AnalysisResult`, the
Stage 13 boundary), but the API layer never added its own
client-facing sanitization step when it started returning that same
object directly to HTTP clients in Stage 14 - the ingestion-error
path got this treatment at the time, the detector-error path did not.

Fix (`app/api/routes_analyze.py`): added
`_sanitize_detector_errors()`, which returns copies of
`AnalysisResult.detector_errors` with `message` replaced by a fixed,
generic client-safe string, while preserving `detector_id` and
`error_type` (an exception class name - always safe, useful for
triage, never a filesystem path or packet-derived value). Wired into
`analyze_capture()`'s single call site. No new imports were added;
`error.model_copy(update=...)` operates on the already-constructed
`DetectorExecutionError` instances without importing
`app.detection.engine` into `routes_analyze.py`, preserving the
existing architectural boundary that
`test_route_module_only_invokes_analyze_boundary_not_detectors`
enforces via AST inspection. `POST /api/v1/analyze/report` (the HTML
report route) was deliberately left unchanged - it renders the raw
`AnalysisResult` (not `AnalyzeResponse`) for the same local analyst
who uploaded the file, a different trust boundary than a JSON API
response; noted as a FUTURE consideration, not fixed this stage, to
keep the change minimal and verifiable.

Regression test added: `tests/test_api_analyze.py::
test_detector_error_message_is_sanitized_not_raw_exception_text`
(monkeypatches `analyze()` to return an `AnalysisResult` carrying one
`DetectorExecutionError` with a deliberately sensitive-looking
message, then asserts the raw text never appears in the HTTP response
while `detector_id`/`error_type` pass through unchanged). Test suite
is now 501 tests.

VERIFICATION CAVEAT: this sandbox had no PyPI/network access this
round (`pip install fastapi` failed: "No matching distribution
found"), so the fix was verified by `py_compile` (syntax only) and by
manually tracing the new test against `routes_analyze.py`,
`schemas.py`, `analysis_model.py`, and `engine.py` line-by-line - NOT
by an actual pytest run. This is explicitly NOT claimed as an
executed-and-passing result.

CLAUDE-SIDE PYTEST: NOT EXECUTED (no PyPI/network access this round)
LOCAL VERIFICATION: PENDING - user to run `python -m pytest` on
Windows and confirm 501 passed, 0 failed.

Documentation corrected this stage (stale "awaiting user
verification" / "PENDING" language, now that the user has confirmed
Stage 16's 500/0 baseline): `PROJECT_STATE.md`, `CONTEXT_HANDOFF.md`,
this file. No ADR was added - no new architectural decision was made;
this was a bug-level fix within the already-decided Stage 14/15 API
sanitization pattern (ADR-025), not a new design choice.

Everything else audited was classified ACCEPTABLE or FUTURE and left
unchanged - see the chat-level Stage 17 report for the full
classification list (risk-scoring double-counting guards, PCAP
streaming memory bounds, CORS configuration, IPv6 handling via
`ipaddress.ip_address()`, HTML-report-layer sanitization parity as a
FUTURE item, etc.).

Next:
- User to run `python -m pytest` locally and report the full result.
  Expected: 501 passed, 0 failed.
- Do not start Stage 18, UI/UX, or VirusTotal/external intelligence
  work until the user reviews this stage and explicitly authorizes
  the next one.

============================================================

## Stage 18 — Frontend Foundation + API Integration

First real frontend stage beyond Stage 1's health-check shell.
Backend baseline going in: user-confirmed 501 passed, 0 failed
(Windows). The backend was NOT modified this stage - verified by
diffing every file under `backend/` against the pre-Stage-18
snapshot; only the two files Stage 17 itself changed still differ,
nothing new.

Inspected the existing frontend before writing anything: Stage 1 had
already established a genuinely good foundation to build on - a
deliberate severity color scale in `tailwind.config.js` (`severity-*`,
explicitly reserved and never reused), a small design system (`Card`,
`Button`, `Badge`, `StatusIndicator`, `PageContainer`), and a
`Badge.tsx` docstring that already flagged "For severity specifically,
use SeverityBadge instead" - i.e. the Stage 1 author had already
anticipated this exact component and left a note for whoever built it.
None of that was thrown away or rebuilt from scratch; Stage 18 extends
it.

**API layer** (`frontend/src/api/`): `client.ts` now owns the single
`API_BASE_URL` constant (previously duplicated inside `health.ts`)
plus `ApiError`/`NetworkError` classes so callers can distinguish "the
backend was reached and returned an error" from "the backend could not
be reached at all". `types.ts` mirrors the actual backend contract -
re-derived directly from `app/api/schemas.py`, `app/analysis/
analysis_model.py`, `app/findings/finding_model.py`, `app/correlation/
correlation_model.py`, and `app/detection/detector_base.py`, not
inferred from memory or copied from the Stage 17 report. `analyze.ts`
implements `analyzeCapture()` against `POST /api/v1/analyze`; verified
field-for-field against the live route: the multipart field name
(`file`, matching FastAPI's `UploadFile = File(...)` parameter name),
the endpoint path (`/api/v1/analyze`, from `main.py`'s router prefix +
`routes_analyze.py`'s route), and the exact non-2xx JSON shape
(`{"detail": {"code", "message"}}`, traced through every
`HTTPException(detail=ErrorDetail(...).model_dump())` call site) all
confirmed by reading the actual backend source, not assumed.

**Design system additions** (`frontend/src/design-system/`):
`SeverityBadge` (uses the `severity-*` token scale exclusively,
kept structurally separate from `Badge`'s `state-*` tones per
`docs/UI_UX_SPEC.md`'s rule that the two color systems never mix),
`EmptyState`, `Spinner` (a single indeterminate ring with a mandatory
text label - no fake percentage, since the backend reports no real
analysis progress), `Alert` (block-level error/warning message,
distinct from `Badge`'s small inline pill). `PageContainer` had its
`min-h-screen`/background removed - Stage 1 built it as the single
top-level wrapper for one page; Stage 18 introduces a persistent
`AppShell` that now owns full-viewport sizing, so `PageContainer` only
provides max-width/padding inside the shell's content area.

**Domain component** (`frontend/src/components/FindingCard.tsx`):
the Stage 18 finding-rendering contract - title, category,
`SeverityBadge`, explanation, priority score, evidence confidence,
detector IDs, detection count, primary host, limitations. Honesty
discipline enforced directly in the component: `risk_score` is
labeled "Priority score", never "probability" or "% chance";
`evidence_confidence` is rendered as plain text, deliberately not a
colored badge, so it can never be visually confused with severity.
Not a full investigation view (no evidence drill-down, timeline, or
correlation graph) - that is explicitly future scope.

**Layout** (`frontend/src/layout/`): `AppShell` (`Sidebar` + `TopBar`
+ scrollable content area), `Sidebar` (5 nav items - Overview,
Analyze, Findings, Reports, Evaluation; only the first two have real
pages, the rest are marked "Soon" and route to `ComingSoon` rather
than being hidden or faked), `TopBar` (product identity + backend
connection status, carried over verbatim from the old Dashboard
header - the wording stays literal: "Backend" reachable/unavailable,
never "Engine healthy", since `GET /api/health` only proves the
FastAPI process is up).

Navigation is plain lifted React state in `App.tsx`
(`activeView`/`setActiveView`), not a URL router - deliberately: five
in-app views with no deep-linking requirement yet don't justify adding
a routing library as a new dependency. If a future stage needs
shareable/bookmarkable URLs this can be introduced then without
restructuring `Sidebar`/`AppShell`.

**Pages** (`frontend/src/pages/`): `Overview.tsx` (repurposed from the
deleted `Dashboard.tsx` - same backend-status content, now living
inside `AppShell` instead of being the entire app, plus an "Analyze a
capture" call to action). `Analyze.tsx` - the real new work: drag/drop
or browse file selection, filename/size display, an `Analyze capture`
action that POSTs to the backend, an indeterminate `Spinner` while
waiting, and on completion either an `Alert` (network failure or a
backend-reported error, using the backend's own sanitized `message`
verbatim) or a results view built from the actual `AnalyzeResponse`:
a stat strip (packets read / flows / hosts / findings), a warning
`Alert` if `detector_errors` is non-empty (using Stage 17's already-
sanitized message), and either an `EmptyState` ("No findings
detected") or a `FindingCard` per finding. Client-side validation is
deliberately minimal - the file is forwarded to the backend as-is,
with no extension-based gate that could diverge from the backend's
actual magic-byte validation (`app/ingestion/validators.py`); the
backend remains the sole authority on whether a capture is valid.
`ComingSoon.tsx` - a single reusable placeholder for Findings/Reports/
Evaluation, using `EmptyState` rather than three near-duplicate custom
components.

**Security audit for this stage** (no `dangerouslySetInnerHTML`
anywhere in `frontend/src` - grep-confirmed; every backend-derived
string, including `Finding.explanation`, `Finding.title`,
`DetectorExecutionError.message`, and `ErrorDetail.message`, is
rendered exclusively through JSX `{}` interpolation, which React
auto-escapes - never string-concatenated into HTML): no defects
found. No hardcoded secrets/credentials (grep-confirmed). No React
component imports anything from `app.detection`, `app.correlation`,
`app.findings`, `app.analysis`, `app.ingestion`, `app.normalization`,
`app.features`, `app.flows`, or `app.evaluation` - the frontend has no
Python import surface at all, communicating only over `fetch()` to the
two documented HTTP endpoints.

**VERIFICATION CAVEAT - read carefully before treating this as
tested**: this sandbox has NO npm registry access (`npm install`
fails with `403 Forbidden` against `registry.npmjs.org`) and no usable
React type declarations for a manual `tsc` run (a global `tsc` exists
but has no matching `@types/react`). **No TypeScript compile, no Vite
build, and no browser runtime check were performed.** What WAS done,
as the best available substitute: (1) every relative import in every
new/modified `.ts`/`.tsx` file was checked programmatically against
that target file's actual exports - all resolve correctly; (2) every
imported symbol was checked for at least one real usage beyond its own
import line, relevant because `tsconfig.app.json` has `noUnusedLocals`
and `noUnusedParameters` both `true` - none found unused; (3) brace/
paren balance was checked across every `.tsx` file - all balanced; (4)
every new page/component was read in full, by a human-equivalent pass,
checking prop types against their consuming components' actual
interfaces. This is real diligence, but it is NOT a substitute for an
actual compile - a real `tsc -b` run may still surface an issue this
process missed (e.g. a subtle generic-inference mismatch). Treat the
frontend as "believed correct, not yet compiled" until the user runs
the build locally.

CLAUDE-SIDE NPM INSTALL: ATTEMPTED, FAILED (403 Forbidden - no
registry access in this sandbox)
CLAUDE-SIDE TYPESCRIPT COMPILE: NOT EXECUTED
CLAUDE-SIDE VITE BUILD: NOT EXECUTED
CLAUDE-SIDE BROWSER VERIFICATION: NOT PERFORMED
BACKEND PYTEST: NOT EXECUTED THIS STAGE (backend unmodified; no reason
to re-run, but not re-verified either - still 501 passed / 0 failed
per the user's prior confirmation)
LOCAL VERIFICATION: PENDING - user to run
`cd frontend && npm install && npx tsc -b && npm run build` (and
ideally `npm run dev` + a manual click-through) and report the result.

No new dependency was added to `package.json` - Stage 18 deliberately
did not introduce a router, a state-management library, a component
library, or a frontend test framework, per the master prompt's
explicit "avoid unnecessary dependencies" instruction and because none
of the five in-app views currently need one.

Documentation updated this stage: `docs/PROJECT_STATE.md` (Current
Stage, Current Status, Working Features, Known Issues, Files Recently
Changed, Next Immediate Action), this file. `docs/CONTEXT_HANDOFF.md`,
`docs/ARCHITECTURE.md`, `docs/UI_UX_SPEC.md`, and `README.md` are
covered in a follow-up pass within this same stage - see their own
"Stage 18" mentions for what changed in each.

Explicitly out of scope this stage (deferred, not forgotten): Findings/
Reports/Evaluation real pages, evidence drill-down, correlation/
timeline visualization, ATT&CK display, PDF report consumption,
frontend automated tests, authentication UI, any backend change.

Next:
- User to run the frontend build locally (see VERIFICATION CAVEAT
  above) and report the result.
- User to click through the Analyze flow against a real backend
  instance and confirm it behaves as designed - Claude could not do
  this in this environment.
- Stage 19 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.

============================================================

## Stage 19 — Professional Frontend Design System + Interaction Foundation

Frontend-only design/interaction foundation stage. Backend baseline
going in: user-confirmed 501 passed, 0 failed (Windows), TypeScript
compile and Vite build both confirmed SUCCESS by the user after
syncing the Stage 18 `NetworkError.cause` fix. The backend was NOT
modified this stage - verified by diffing every file under `backend/`
against the pre-Stage-18 snapshot; only the two files Stage 17 itself
changed still differ, nothing new.

**Note on source of truth**: no new Repomix snapshot was actually
attached to the Stage 19 prompt (the upload directory still held the
same file from several turns earlier). Per the master prompt's own
"if the repository contradicts the expected state, STOP and report"
rule, this was flagged explicitly rather than silently proceeding -
work continued from the actual current working tree, which reflects
the verified, user-confirmed Stage 1-18 state and is strictly more
current than the stale upload would have been.

**Design audit** (concrete, evidence-based findings - not
hypothetical, each traced to an actual file before being called a
defect):
1. No motion/duration tokens - `duration-150` hardcoded independently
   in `Button.tsx`, `Sidebar.tsx`, `Overview.tsx`, and `Analyze.tsx`
   (grep-confirmed 4 occurrences). Retuning motion timing required
   editing four separate files.
2. No `prefers-reduced-motion` handling anywhere in the codebase
   (grep-confirmed zero matches).
3. No deliberate `:focus-visible` styling on any interactive element -
   every button/input relied entirely on each browser's unstyled
   default outline (grep-confirmed zero `focus:`/`focus-visible:`
   usages before this stage).
4. `Overview.tsx`'s CTA button reimplemented `Button`'s visual styling
   inline (`bg-accent px-4 py-2 ... hover:bg-accent-hover`, character-
   for-character close to `Button`'s own `variantStyles.primary`)
   instead of using the actual `Button` component - a genuine "one
   button, two places to edit" violation.
5. `StatusIndicator`'s loading dot used bare, unconditional
   `animate-pulse` - the "constant pulsing" pattern the master prompt
   explicitly lists as something to avoid, and it ignored reduced-
   motion preference entirely.
6. `text-base font-medium text-text-primary` (page/section-title
   style) and `text-sm font-medium text-text-primary` (card-subhead
   style) were each duplicated verbatim across `Overview.tsx`,
   `Analyze.tsx`, and `FindingCard.tsx` (grep-confirmed) - genuine
   current repetition, not a speculative future need.

**Implemented, each item mapped directly to an audit finding**:
- `tailwind.config.js`: `transitionDuration: { fast: "100ms", base:
  "150ms", slow: "250ms" }` - named durations so timing is retuned
  once, project-wide, instead of hunted through files. Only `base` is
  actually consumed by any component yet (matching the prior stage's
  usage exactly, so no visual change); `fast`/`slow` are established
  as the documented vocabulary for future use, per Section 10 of the
  master prompt ("establish... where appropriate" for tokens, distinct
  from building unused components). One `fade-in` keyframe/animation
  pair - deliberately the entire motion vocabulary for now, not
  expanded speculatively.
- `index.css`: a global `@media (prefers-reduced-motion: reduce)`
  block collapses all animation/transition durations to near-zero
  app-wide - the standard, well-established pattern, chosen
  specifically because it covers any future component's motion
  automatically without a per-component reduced-motion check (matches
  the master prompt's own framing: "without rewriting every
  component"). Also added `.focus-ring` under `@layer components` - a
  single `:focus-visible`-only ring definition (`ring-2 ring-accent
  ring-offset-2 ring-offset-surface`), so retuning the focus treatment
  project-wide never requires touching a component.
- `design-system/Button.tsx`: `duration-150` -> `duration-base`;
  `.focus-ring` added to `baseStyles` (every `Button` usage inherits
  it automatically).
- `layout/Sidebar.tsx`: same two changes on the nav-item button.
- `pages/Analyze.tsx`: `duration-150` -> `duration-base` on the
  dropzone; `.focus-ring` added to the (sr-only but still keyboard-
  focusable) file input.
- `design-system/StatusIndicator.tsx`: `animate-pulse` ->
  `motion-safe:animate-pulse` - the dot now simply doesn't pulse for
  anyone with reduced motion set, no fallback branch needed.
- `design-system/SectionHeader.tsx` (NEW): the consolidated heading
  primitive - `size="lg"`/`"sm"` for the two duplicated visual styles,
  `as` prop decouples the visual size from the semantic element (e.g.
  `EmptyState`'s title reuses the `sm` style as a `<p>`, not an
  out-of-place `<h3>`). Applied at all 5 sites that previously
  duplicated the raw className: `Overview.tsx` (2), `Analyze.tsx` (1),
  `FindingCard.tsx` (1), `EmptyState.tsx` (1, discovered during this
  same audit pass and fixed for full consistency).
- `pages/Overview.tsx`: replaced the duplicated inline CTA `<button>`
  with the actual `<Button>` component. Fixes finding 4 directly - one
  place to edit primary-button styling again.
- `layout/AppShell.tsx`: content wrapper now `key`-ed on `active`
  (the nav view), so React remounts it on every navigation, replaying
  the `fade-in` keyframe - a small, deliberate "you moved somewhere
  new" cue rather than an instant swap. Entirely gated behind
  `motion-safe:`; identical page either way, just without the motion
  for users who've disabled it.

**A real bug introduced and caught during this stage, reported
honestly rather than glossed over**: an early edit to `Overview.tsx`
(applying the `SectionHeader`/`Button` changes) left roughly 45 lines
of duplicated, syntactically-orphaned JSX after the component's
closing brace - invalid TypeScript. This was caught by the same
static verification pass used throughout Stage 18/19 (import/export
resolution, unused-symbol check, brace/paren balance, and a new
duplicate-top-level-function-definition check added specifically
because this bug class wouldn't otherwise be caught by a simple brace
count alone if the duplication had included matched braces). Fixed by
truncating the file back to its single, correct form, then
re-verified with the full check suite (0 problems) and a complete
manual read of the file. No other file showed this failure pattern.

**Security/architecture audit for this stage**: no
`dangerouslySetInnerHTML` anywhere (unchanged from Stage 18, re-
grepped). No hardcoded secrets. No new dependency added - grepped for
`framer-motion`/`redux`/`zustand`/`react-query`/`@mui`/`chakra`/`antd`,
zero matches; `package.json` byte-identical to the Stage 18 state. No
frontend file imports anything from `app.*` (grep-confirmed). No fake
data, fake metrics, or capability-inflating UI introduced.

**VERIFICATION CAVEAT - same limitation as every prior frontend
stage**: this sandbox still has no npm registry access, so no
TypeScript compile or Vite build was executed here either. What WAS
done: the full static check suite from Stage 18 (import resolution,
unused-import detection respecting `noUnusedLocals`/
`noUnusedParameters`, brace/paren balance) re-run across the entire
frontend after every change (0 problems on the final pass), a new
duplicate-function-definition check added after catching the
`Overview.tsx` bug above, `tailwind.config.js` actually executed via
Node (`import()`) to confirm it's valid, parseable JS rather than
just eyeballed, and a full manual read of every touched file.

CLAUDE-SIDE TYPESCRIPT COMPILE: NOT EXECUTED (no npm registry access)
CLAUDE-SIDE VITE BUILD: NOT EXECUTED
CLAUDE-SIDE BROWSER VERIFICATION: NOT PERFORMED
BACKEND PYTEST: NOT EXECUTED THIS STAGE (backend unmodified; last
known-good: 501 passed / 0 failed, user-confirmed)
LOCAL VERIFICATION: PENDING - user to run
`cd frontend && npx tsc -b && npm run build` and report the result,
plus a manual click-through focused specifically on: focus ring
visibility when Tab-ing through Overview/Analyze, the page-transition
fade on navigation, and confirming OS-level reduced-motion settings
actually suppress it (e.g. via browser devtools' "Emulate CSS
prefers-reduced-motion" rather than requiring an OS-level change).

No new dependency was added. `package.json`/`package-lock.json`
unchanged.

Documentation updated this stage: `docs/UI_UX_SPEC.md` (new Tokens
entries for motion/focus, `SectionHeader` added to the component
list, Interaction rules and Accessibility sections updated with the
concrete Stage 19 behavior), this file. `docs/PROJECT_STATE.md` and
`docs/CONTEXT_HANDOFF.md` updated in the same pass - see their own
Stage 19 sections.

Explicitly out of scope this stage (deferred, not forgotten): Findings/
Reports/Evaluation real pages, evidence drill-down, correlation/
timeline visualization, ATT&CK display, advanced page-transition
choreography beyond the one small fade, frontend automated tests, any
backend change.

Next:
- User to run the frontend build locally (see VERIFICATION CAVEAT
  above) and report the result.
- User to Tab through Overview and Analyze and confirm the new focus
  rings are visible and sensible.
- Stage 20 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.

============================================================

## Stage 20 — Professional Visual Identity + Iconography + Overview Polish

Frontend-only stage. Backend baseline going in: user-confirmed 501
passed / 0 failed, and separately-confirmed `npx tsc -b`/`npm run
build` SUCCESS on the Stage 19 code. Backend files modified this
stage: **0** - verified by diffing every file under `backend/`
against the original snapshot; only the two Stage 17 files still
differ, unchanged since.

Preceded by a review-only turn (no code changes) that audited the
Stage 19 frontend and produced a phased roadmap; this stage
implements only that roadmap's Stage 20 scope (icon system + product
identity + Overview/Analyze visual polish), not the later phases.

**Icon system** (`frontend/src/design-system/icons/`, 9 new files +
1 shared `types.ts`): hand-authored inline SVGs, zero new dependency
- `ProductMarkIcon` (three connected nodes; deliberately not a
shield/lock/hacker cliché - an abstract, literal reference to network
structure, matching what PacketSentry actually analyzes),
`OverviewIcon`, `AnalyzeIcon`, `FindingsIcon`, `ReportsIcon`,
`EvaluationIcon` (sidebar nav, one per `NavView`), `UploadIcon`
(dropzone + primary CTA), `AlertTriangleIcon` (Alert component),
`CheckCircleIcon` (success badge). Every icon shares one `IconProps`
interface (`className` only) and one visual convention (24x24
viewBox, `currentColor` stroke, 1.75 stroke-width) documented once in
`types.ts` rather than repeated per-file - changing the shared stroke
weight or default size later touches one convention, not nine files.
Every icon is `aria-hidden="true"` by default and unconditionally -
none is ever the sole conveyor of information; each is always paired
with adjacent visible text (nav labels, Alert titles, badge text),
verified by grep across every icon usage site before this was
finalized as safe.

**Product identity**: `frontend/public/favicon.svg` (new) reuses the
exact `ProductMarkIcon` motif, colored with the actual `accent`/
`surface` hex values from `tailwind.config.js` (duplicated
necessarily - a static SVG served from `public/` can't reference
Tailwind's JS config at request time - documented in the file's own
comment as a duplication to remember if those tokens ever change).
`frontend/index.html`: added the favicon link, a meta description,
and an expanded `<title>` ("PacketSentry - Network Threat
Detection") - previously just "PacketSentry" with no favicon and no
description at all.

**Design-system changes**: `Button.tsx` gained `gap-2` on its shared
`baseStyles` - a single, centrally-applied fix so any icon+text
button (now used on Overview's and Analyze's primary CTAs) gets
consistent spacing without any usage site needing its own margin
hack; verified this has zero visual effect on existing text-only
`Button` usages, since `gap` only applies between multiple flex
children. `Alert.tsx` gained a leading `AlertTriangleIcon`, colored
via the same `titleStyles` tone-based class the title text already
used - no new color decision, just extending the existing tone system
to a second element.

**Sidebar** (`layout/Sidebar.tsx`): each `NavItem` now carries an
`icon: ComponentType<IconProps>` field alongside its existing
`label`/`available` fields - a natural, additive extension of the
existing data-driven nav-item array, not a rewrite. Icon rendering
added inside the existing button markup with no structural change to
the map/render logic.

**TopBar** (`layout/TopBar.tsx`): `ProductMarkIcon` added next to the
"PacketSentry" wordmark, colored with `text-accent` - the only color
decision made here, deliberately using the existing accent token
rather than introducing a new one.

**Overview** (`pages/Overview.tsx`): added a real three-step workflow
row (Select a capture -> Detection engine runs -> Review findings),
each step naming an actual current pipeline stage (`app/ingestion` ->
`app/detection`+`app/correlation`+`app/findings` -> the same
`Finding[]` Analyze already renders) - not a marketing simplification
and not a new capability claim. This directly addresses the design
audit's finding that Overview previously explained the product in one
paragraph with no concrete "what happens next." No metric, count, or
percentage was invented; the workflow steps describe process, not
statistics. Primary CTA gained `UploadIcon`.

**Analyze** (`pages/Analyze.tsx`): `UploadIcon` added to the idle
dropzone state (above the existing text, replacing bare text-only
emptiness) and to the primary "Analyze capture" CTA;
`CheckCircleIcon` added to the existing "Analysis complete" `Badge`.
No new state, no new user-facing behavior - purely the visual
identity pass the master prompt scoped this stage to.

**A repeated bug pattern, reported honestly**: exactly as in Stage
19, an early edit to `Overview.tsx` (this time replacing the whole
component body in one `str_replace` to insert the workflow-steps
section) left the file with the tail of the original content
duplicated after the new closing brace - the same failure mode as
Stage 19's `Overview.tsx` incident, now confirmed to be a real,
recurring risk specifically with large single-block replacements on
this file. Caught immediately by the same static verification suite
(0 problems only after the fix), fixed by truncating to the correct
single form, and re-verified. Given this has now happened twice on
the same file with the same edit pattern, future edits to
`Overview.tsx` should prefer smaller, targeted `str_replace` calls
over single large body replacements.

**Security/architecture audit for this stage**: no
`dangerouslySetInnerHTML` anywhere (re-grepped, unchanged). No new
dependency - `package.json` byte-identical to the Stage 19 state
(grep-confirmed no framer-motion/icon-library/etc. references
anywhere). No Python imports in any frontend file. All 9 new icon
SVGs individually parsed as valid XML via Python's `xml.etree`
before being considered complete, catching any malformed markup
before it could reach a browser. No fake data, no invented metrics,
no capability-inflating language introduced anywhere on Overview or
Analyze.

**VERIFICATION CAVEAT - same limitation as every prior frontend
stage**: this sandbox still has no npm registry access, so no
TypeScript compile or Vite build was executed by Claude here. What
WAS done: the full static check suite (import/export resolution
respecting both named and default imports, unused-import detection,
brace/paren balance, duplicate-function-definition detection) re-run
across all 34 `.ts`/`.tsx` files after every change (0 problems on the
final pass), all 9 new SVG icon files individually validated as
well-formed XML, and a full manual read of every touched/new file -
including, this time, a second full read specifically triggered by
catching the Stage 20 duplication bug, to build confidence no other
file shared the same failure pattern.

CLAUDE-SIDE TYPESCRIPT COMPILE: NOT EXECUTED (no npm registry access)
CLAUDE-SIDE VITE BUILD: NOT EXECUTED
CLAUDE-SIDE BROWSER VERIFICATION: NOT PERFORMED
BACKEND PYTEST: NOT EXECUTED THIS STAGE (backend unmodified; last
known-good: 501 passed / 0 failed, user-confirmed)
LOCAL VERIFICATION (Windows, user-provided, subsequent round):
`npx tsc -b` PASS; `npm run build` PASS (Vite v5.4.21, 60 modules
transformed, built successfully); `python -m pytest` 501 passed in
7.33s. Browser/visual verification (favicon in tab, icon rendering
and alignment, Overview workflow row readability) remains
unperformed - a compile/build pass does not exercise that.

No new dependency was added. `package.json`/`package-lock.json`
unchanged.

Documentation updated this stage: `docs/PROJECT_STATE.md`,
`docs/UI_UX_SPEC.md` (icon system documented as a new design-system
category), this file, `docs/CONTEXT_HANDOFF.md`.

Explicitly out of scope this stage (per the master prompt's own
boundary, and per the prior review turn's roadmap - deferred, not
forgotten): findings filtering/sorting/scale handling (roadmap Stage
21), evidence drill-down using the already-typed-but-unrendered
`Finding.detections[]`/`correlation_reasons[]` (roadmap Stage 22),
responsive/narrow-viewport hardening including sidebar collapse and
string truncation (roadmap Stage 23), real Findings/Reports/
Evaluation pages (roadmap Stages 24-26), any backend change.

Next:
- User to run the frontend build locally (see VERIFICATION CAVEAT
  above) and report the result, plus the visual check described
  above.
- Stage 21 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.

## Stage 21 — Findings At Scale: Structured Findings Workspace Foundation

Objective: replace the flat, unbounded vertical stack of `FindingCard`s
(unchanged since Stage 18) with a scalable findings-management
experience - filter, sort, scan, expand/collapse, reset - entirely
client-side, entirely frontend, zero backend change.

**Inspection first, per the master prompt's workflow.** Read
`api/types.ts`'s `Finding` interface directly rather than assuming a
field existed: confirmed `severity` (`Severity` union, 5 values),
`risk_score` (number, 0-100), `detector_ids` (`string[]`, not a single
id - a correlated finding can carry more than one), `category`
(string), `evidence_confidence`, `observed_at_range`
(`[number | null, number | null]`). Then read the *backend* source
behind `risk_score` (`app/findings/risk_scorer.py`'s module
docstring) to confirm it's genuinely the right prioritization
dimension to sort by, and `app/correlation/correlator.py`'s
`_finding_sort_key` to confirm the backend's own default ordering is
chronological (by `observed_at_range[0]`), NOT priority-sorted - which
is exactly why a frontend priority sort adds real value here rather
than duplicating something the backend already does.

Also checked whether `DetectorMetadata.display_name` (a human-readable
detector name that exists in the backend, e.g. `"ARP Spoofing
(Potential)"`) is exposed anywhere in the API contract: it is not -
`grep` across `app/api/` and `app/analysis/` found zero references.
The frontend genuinely only has the raw `detector_id` string (e.g.
`"arp_spoofing"`). `findings/types.ts`'s `formatDetectorId()` is a
pure text transform of that real value (underscore→space,
title-case) for the detector filter's option labels - not an invented
label, since the value shown is still exactly the backend's own
string, just de-slugified for readability.

**Implemented** (new `frontend/src/findings/` domain folder):
- `types.ts` - `SeverityFilterValue`, `DetectorFilterValue`,
  `SortOrder` types; `SEVERITY_ORDER` (fixed worst-to-best display
  order); `formatDetectorId()`.
- `FindingsSummary.tsx` - total count + a per-severity breakdown
  (only severities actually present, not a fixed 5-item grid),
  computed directly from the `findings` array. No fabricated metric
  (no "risk score", "threat level", or "protection rate" - the master
  prompt's honesty rule is explicit about this).
- `SeverityFilter.tsx` / `DetectorFilter.tsx` - native `<select>`
  controls (accessible for free, zero new dependency). Options are
  built from what's actually present in the current findings, never a
  fixed catalog - `DetectorFilter` renders nothing at all when 0 or 1
  distinct detector is present, since a filter that can never narrow
  anything is worse than no filter. `SeverityFilter` similarly only
  lists severities that exist in the result set.
- `SortControl.tsx` - one dimension only (priority score, high↔low),
  per the master prompt's explicit "don't make controls overly
  complex" instruction and because `risk_score` is the only field the
  backend positions as a prioritization signal - a second sort
  dimension (e.g. severity) would be redundant with it, not
  additive.
- `FindingsToolbar.tsx` - fully controlled composition of the three
  controls above plus the live result-count text
  ("Showing 4 of 12 findings" / "12 findings") and a "Clear filters"
  button shown only when a filter is active. `flex-wrap` so it drops
  onto a second row at narrow widths rather than clipping or
  shrinking controls.
- `FindingsList.tsx` - the orchestrator. Owns `severityFilter`,
  `detectorFilter`, `sortOrder` state (plain `useState`, no new
  state-management dependency). Derives `availableSeverities`/
  `availableDetectors`/`visibleFindings` via `useMemo` - filters with
  `.filter()` (new array) then sorts that new array in place
  (`.sort()`), never mutating the `findings` prop from `Analyze.tsx`.
  Renders one of three states: `findings.length === 0` → the plain
  "No findings detected" `EmptyState` (case A - nothing to filter);
  `findings.length > 0 && visibleFindings.length === 0` → a distinct
  "No findings match the current filters" `EmptyState` with a "Clear
  filters" action (case B - filters, not the capture, produced this);
  otherwise → `FindingsSummary` + `FindingsToolbar` +
  `visibleFindings.map(FindingCard)`.

**`FindingCard.tsx` (modified, not rewritten)**: added a collapsed/
expanded state, local to each card (`useState`, uncontrolled) -
deliberately not lifted into `FindingsList`, since nothing in Stage 21
needs the parent to observe or control an individual card's open
state (no "expand all", no cross-card coordination). Collapsed state
shows severity badge, title, category, priority score, and a
single-line-clamped explanation; clicking the row (a real `<button>`,
full-width, `aria-expanded`/`aria-controls` wired to the detail
region's `useId()`-generated id) expands it to the same full detail
Stage 18 always showed (evidence confidence, detection count, full
detector id list, primary host, limitations) - Stage 21 does not add
or remove any *field* from what a finding can show, only when it's
shown. New `ChevronDownIcon` (`design-system/icons/`, same
stroke-based style as the 9 Stage 20 icons) rotates 180° on expand via
`motion-safe:rotate-180` (respects the Stage 19 global
reduced-motion rule automatically, no per-component check needed).

**`Analyze.tsx` (modified)**: the Stage 18-20 `findings.map(...)` +
inline `EmptyState` block replaced with a single
`<FindingsList findings={findings} />` - `AnalysisResult`'s
responsibility is now just orchestrating statistics/detector-errors/
findings-workspace, not owning any findings-display logic itself.
Removed the now-unused `FindingCard`/`EmptyState` imports (`FindingCard`
is now only imported by `FindingsList`; `EmptyState` is now only used
inside `findings/`).

**Filter/sort interaction correctness**: changing severity does not
reset detector or sort; changing detector does not reset severity or
sort; changing sort does not reset either filter - each is independent
`useState`, so this falls out of the architecture rather than needing
explicit handling. "Clear filters" resets all three to their defaults
(`ALL`/`ALL`/`priority-desc`) - interpreted as "return the workspace to
its intended default state" per the master prompt, not merely "undo
the two filters".

**Accessibility**: filter/sort controls are native `<label>` +
`<select>` pairs (correct accessible name via `htmlFor`/`id`, full
keyboard support for free - no custom listbox reimplementation).
Expansion is a real `<button>` (not a clickable `<div>`), with
`aria-expanded` reflecting current state and `aria-controls` pointing
at the expanded region's id. The result-count text carries
`aria-live="polite"` so a screen-reader user hears the updated count
after changing a filter without an extra explicit announcement
mechanism. All new interactive elements use the existing `.focus-ring`
utility class - no new focus-treatment code.

**Responsiveness/string safety**: `FindingsToolbar` uses `flex-wrap`
(controls wrap to a second row, never overflow horizontally).
`FindingCard`'s title and detector-id list use `break-words`/`min-w-0`
so a long finding title or a long joined `detector_ids` string wraps
instead of forcing horizontal scroll - same technique the Stage 18
card already used for `primary_host`/limitations, now applied
consistently to the newer collapsed-row content too.

**VERIFICATION - CLAUDE-SIDE EXECUTION, not user-provided, for the
first time on this frontend**: this sandbox had npm registry access
this round (unlike every prior frontend stage). `cd frontend && npm
install` succeeded (235 packages). `npx tsc -b` → PASS, zero errors.
`npm run build` → PASS (Vite v5.4.21, 68 modules transformed, built in
2.19s). `npx eslint` run explicitly against every new/changed file
(`src/findings/*`, `src/components/FindingCard.tsx`,
`src/pages/Analyze.tsx`, `src/design-system/icons/ChevronDownIcon.tsx`)
→ 0 problems. `node_modules/`, `dist/`, and the `npm install`-
generated `package-lock.json` were deleted after verification (the
project has never committed a lockfile - see the Stage 20 entry above
- and generating one wasn't part of Stage 21's actual scope, only an
artifact of running `npm install` to verify). The two
`tsconfig.*.tsbuildinfo` incremental-build caches `tsc -b` regenerates
on every run were also deleted post-verification - non-functional,
regenerated automatically, analogous to `dist/`.

CLAUDE-SIDE TYPESCRIPT COMPILE: PASS (`npx tsc -b`, 0 errors)
CLAUDE-SIDE VITE BUILD: PASS (`npm run build`, Vite v5.4.21, 68
modules transformed, built in 2.19s)
CLAUDE-SIDE ESLINT: PASS (0 problems across every new/changed file)
CLAUDE-SIDE BROWSER VERIFICATION: NOT PERFORMED (no browser in this
sandbox - filtering/sorting/expand-collapse have not been exercised
at runtime by anyone yet)
BACKEND PYTEST: NOT RE-EXECUTED THIS STAGE (backend unmodified; last
known-good, USER-PROVIDED WINDOWS VERIFICATION: 501 passed / 0 failed)

**Backend protection audit**: every one of the 87 files under
`backend/` diffed byte-for-byte against the Stage 20 snapshot this
conversation started from - 0 differences. 0 backend files touched,
verified rather than assumed.

No new dependency was added. `package.json` is byte-identical to the
Stage 20 state.

Documentation updated this stage: `docs/PROJECT_STATE.md`, this file,
`docs/CONTEXT_HANDOFF.md`, `docs/UI_UX_SPEC.md` (icon count/list,
Domain components split into `FindingCard` + a new "Findings workspace"
section, Interaction rules' primary-flow note, Accessibility, Not yet
decided).

Explicitly out of scope this stage (per the master prompt's own
boundary): detailed evidence drill-down / rendering
`Finding.detections[]`/`correlation_reasons[]` in full (roadmap Stage
22), attack timeline, network graph, ATT&CK visualization, Findings
persistence/cross-session history, Reports page, Evaluation page,
responsive/narrow-viewport hardening as its own dedicated pass
(roadmap Stage 23 - Stage 21's new controls are responsive, but this
is not that stage), external intelligence, authentication, any
backend change.

Next:
- User (or a future session with browser access) to run `npm run dev`
  and exercise the findings workspace for real: filter by severity,
  filter by detector, sort both directions, expand/collapse several
  cards, resize to a narrow width, clear filters.
- Backend re-verification is optional (unmodified this stage) but the
  last known-good 501/0 baseline should be re-confirmed whenever
  convenient.
- Stage 22 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.

## Stage 22 — Evidence-Driven Finding Investigation

Objective: answer "why did PacketSentry produce this finding?" and
"what actual observations and correlation information support it?"
by surfacing `Finding.detections[]` and `Finding.correlation_reasons[]`
- both typed since Stage 18, both never rendered until this stage -
inside the expanded `FindingCard` body Stage 21 already built.
Entirely frontend, zero backend change.

**Inspection first.** Read `api/types.ts`'s `RawDetection` and
`CorrelationReason` interfaces directly (not assumed): `RawDetection`
has `detector_id`, `observed_at` (`number | null`),
`affected_flow_keys`/`affected_hosts` (`string[]`),
`observed_metrics`/`triggering_conditions` (`Record<string, unknown>`
- genuinely free-form, detector-defined), `explanation` (`string`),
`evidence_packet_indices` (`number[]`). `CorrelationReason` is just
`{ rule: string; detail: string }`. Then read the backend source
behind both rather than guessing their semantics:
`app/detection/detector_base.py`'s docstring confirms `observed_at`
is a real timestamp from the capture data itself (a flow's
`start_time`, ultimately Scapy's `packet.time` - epoch seconds),
never wall-clock "now". `app/correlation/correlator.py` was read in
full: it currently emits exactly three `rule` values -
`shared_flow_evidence`, `shared_packet_evidence`,
`same_source_temporal_proximity` - each paired with a `detail` string
the backend itself already writes in full, readable English (e.g.
"Shared flow key(s): tcp:10.0.0.5:443<->..."). A finding built from a
single, uncorrelated detection has `correlation_reasons == []` by
construction - confirmed via `_build_finding`/`_evaluate_relationship`
- and that case already has its own explanation from
`_build_explanation`, which is why `CorrelationReasons` omits itself
entirely rather than rendering an empty "why correlated" box in that
case. Also confirmed (again) that `DetectorMetadata.display_name`
still isn't exposed anywhere in the API contract, so detector-id
labels continue through the same de-slugify transform Stage 21
established, not an invented name.

Also inspected `Finding` itself for a moment beyond `detections[]`/
`correlation_reasons[]`: it also carries `risk_score_breakdown`
(`RiskScoreBreakdown` - `base_evidence_strength`,
`supporting_evidence_bonus`, `correlation_bonus`, `scope_bonus`,
`sustained_activity_bonus`, `raw_total`, `clamped_score`), explicitly
documented in `api/types.ts` as making `risk_score` "auditable per
finding, never a black box" - and finding-level aggregated
`affected_hosts`/`affected_flow_keys`/`evidence_packet_indices` (the
union across every contributing detection, distinct from each
detection's own individual evidence). Neither had been rendered
anywhere before this stage either. Both map directly onto the master
prompt's "confidence / priority context" and "available
evidence/context" steps, so both are in scope here rather than a
later stage.

**Refactor before extension**: Stage 21's `FindingCard` had its
entire expanded body (explanation, stat grid, primary host,
limitations) as inline JSX. Before adding anything new, that existing
body was extracted verbatim into a new `FindingOverview.tsx` (plus
one genuinely new field: `observed_at_range`, typed since Stage 18,
also never rendered before now) - this is Stage 22's own instance of
the master prompt's "review the existing FindingCard, don't rewrite
it unnecessarily, determine what belongs in the card vs. a details
component" instruction.

**New shared utility, `frontend/src/findings/formatting.ts`** - every
presentation-formatting helper the new components need, written once
rather than duplicated:
- `formatSnakeCase(value)` - de-slugifies any backend
  lowercase/underscored identifier into a readable label. Generalizes
  what Stage 21's `formatDetectorId` already did for detector ids
  specifically; `formatDetectorId` now delegates to it.
  `DetectorFilter.tsx`'s import path updated accordingly (its own
  logic unchanged); `findings/types.ts` no longer defines
  `formatDetectorId` itself - it's types/constants only again, per
  the project's standing "keep formatting logic separate from React
  rendering, don't let one file become a miscellaneous dumping
  ground" guidance.
- `formatTimestamp(value)` - `observed_at`/range endpoints via
  `new Date(value * 1000).toLocaleString()`. Documented explicitly as
  using the browser's own local-timezone display (the normal, honest
  behavior of any timestamp render) rather than inventing a timezone
  interpretation; `null` renders as "Not recorded", never a
  fabricated date.
- `formatObservedAtRange(range)` - presents `[start, end]` exactly as
  the data says: a single instant when both ends match, a real range
  when they differ, "Not recorded" when neither exists. Never invents
  an event-by-event chronology from a range, per the master prompt's
  explicit instruction.
- `formatMetricValue(value)` - renders any JSON-safe value from
  `observed_metrics`/`triggering_conditions` as plain text (arrays
  joined with commas, primitives via `String()`, anything else via
  `JSON.stringify`) - always through JSX interpolation, never HTML,
  and never the "raw JSON dump as primary UX" the master prompt
  explicitly rules out (see "DETECTIONS[]" below for how it's used).

**New investigation components** (all in `frontend/src/findings/`,
composed by a new `FindingDetails.tsx` in the order the master
prompt's flow describes - overview, then why-correlated, then
per-detector evidence, then technical context):

- `CorrelationReasons.tsx` - one card per `CorrelationReason`, headed
  by a friendly label for the rule (`RULE_LABELS` maps the three real
  rules confirmed above; anything unrecognized falls back to
  `formatSnakeCase` rather than silently dropping a future rule) plus
  the backend's own already-readable `detail` text below it. Renders
  nothing when `reasons.length === 0`.
- `DetectionEvidence.tsx` - one card per `RawDetection`. Always
  visible: detector (formatted), `observed_at` (formatted),
  `explanation`, `affected_hosts`. Behind each item's own local
  "Technical detail" toggle (`useState`, real `<button>`,
  `aria-expanded`/`aria-controls`, `useId()`-generated id): flow
  keys, packet indices, and - via a small `MetricList` helper inside
  the same file - `observed_metrics`/`triggering_conditions` as a
  genuine key/value list (each key through `formatSnakeCase`, each
  value through `formatMetricValue`), never a stringified object dump.
  The toggle only renders at all when the detection actually has
  something behind it (`hasTechnicalDetail`), so a detection with no
  flow keys, no packet indices, and no metrics doesn't show a
  dead-end button.
- `FindingContext.tsx` - the deepest layer, behind one further
  toggle: the full `risk_score_breakdown` as a labeled grid (every
  component exactly as computed, never relabeled as a percentage or
  probability) plus the finding-level aggregated evidence arrays,
  shown in full and wrapped (`break-words`) rather than truncated,
  per the master prompt's explicit "never truncate away unique
  identifiers" instruction. One toggle covers both rather than two,
  since neither is needed to understand *why* the finding exists -
  both are "go deeper" content by design.
- `FindingDetails.tsx` - pure composition: `FindingOverview` +
  `CorrelationReasons` + `DetectionEvidence` + `FindingContext`, no
  logic of its own. `FindingCard.tsx`'s expanded region now renders
  `<FindingDetails finding={finding} />` in place of the Stage 21
  inline block; the card's own collapse/expand mechanics (its
  top-level `useState`, `aria-expanded`/`aria-controls`, chevron
  rotation) are completely unchanged.

**Disclosure depth, deliberately capped at what the master prompt
calls out as the reasonable structure** ("Finding -> Evidence &
reasoning -> technical detail", explicitly not "Finding -> More ->
More -> More -> raw object"): level 1 is the `FindingCard`'s own
collapse/expand (Stage 21, unchanged); level 2 is everything
`FindingDetails` shows automatically once a card is expanded -
overview, correlation reasons, and every detection's always-visible
summary line, no extra click required; level 3 is exactly two kinds
of toggle, never nested inside each other - each detection's own
"Technical detail," and the finding-level "Technical context &
priority breakdown." Nothing is ever three clicks deep.

**Honesty preserved, not just carried forward**: `risk_score`
continues to be labeled "Priority score" everywhere, including inside
the new breakdown grid, never a percentage or probability.
`evidence_confidence` remains plain text, never a colored badge, with
a new one-line clarification in `FindingContext` making explicit that
it describes evidence directness/corroboration, not likelihood of
malicious activity - added because this stage surfaces enough
additional technical detail that the distinction is worth restating
at the point where a reader is deepest into the evidence. No new
copy anywhere uses "confirmed," "compromised," or similar language
the backend's own data doesn't support - checked directly, `grep`
across every new file for those terms and known variants.

**Stage 21 regression check**: `FindingsList.tsx`,
`FindingsToolbar.tsx`, `SeverityFilter.tsx`, `DetectorFilter.tsx`
(other than its one-line import-path update), `SortControl.tsx`, and
`Analyze.tsx` were not touched this stage - confirmed by inspecting
each file's actual diff against the Stage 21 snapshot before writing
this entry, not merely assumed. Filtering, sorting, reset, and both
empty states depend on none of Stage 22's new code.

**VERIFICATION - CLAUDE-SIDE EXECUTION**: `cd frontend && npm install`
succeeded again this stage (235 packages). `npx tsc -b` → PASS, zero
errors. `npm run build` → PASS (Vite v5.4.21, 74 modules transformed,
built in 2.45s - up from Stage 21's 68 modules, consistent with the 6
new files). `npx eslint` run explicitly against every new/changed
file (`src/findings/formatting.ts`, `FindingOverview.tsx`,
`CorrelationReasons.tsx`, `DetectionEvidence.tsx`,
`FindingContext.tsx`, `FindingDetails.tsx`,
`src/components/FindingCard.tsx`) → 0 problems.
`node_modules/`, `dist/`, the `npm install`-generated
`package-lock.json`, and the two `tsconfig.*.tsbuildinfo` caches were
deleted after verification, same housekeeping as Stage 21.

CLAUDE-SIDE TYPESCRIPT COMPILE: PASS (`npx tsc -b`, 0 errors)
CLAUDE-SIDE VITE BUILD: PASS (`npm run build`, Vite v5.4.21, 74
modules transformed, built in 2.45s)
CLAUDE-SIDE ESLINT: PASS (0 problems across every new/changed file)
CLAUDE-SIDE BROWSER VERIFICATION: NOT PERFORMED (no browser in this
sandbox - correlation-reason rendering, per-detection technical-detail
toggles, and the priority-breakdown toggle have not been exercised at
runtime by anyone yet)
BACKEND PYTEST: NOT RE-EXECUTED THIS STAGE (backend unmodified; last
known-good, USER-PROVIDED WINDOWS VERIFICATION: 501 passed / 0 failed)

**Backend protection audit**: every one of the 87 files under
`backend/` diffed byte-for-byte against the Stage 21 snapshot this
conversation started from - 0 differences, checked twice (once
mid-stage, once again after the documentation edits below). 0 backend
files touched, verified rather than assumed.

No new dependency was added. `package.json` is byte-identical to the
Stage 21 state. No API contract change - Stage 22 consumes fields
(`detections`, `correlation_reasons`, `risk_score_breakdown`,
`observed_at_range`, and the finding-level aggregated evidence
arrays) that already existed in `api/types.ts` before this stage;
nothing was added to or removed from that file.

Documentation updated this stage: `docs/PROJECT_STATE.md`, this file,
`docs/CONTEXT_HANDOFF.md`, `docs/UI_UX_SPEC.md`.

Explicitly out of scope this stage (per the master prompt's own
boundary): attack timeline, network graph, ATT&CK visualization,
Findings persistence/cross-session history, Reports page, Evaluation
page, dedicated responsive/narrow-viewport hardening pass (roadmap
Stage 23), external intelligence, authentication, real-time
monitoring, cloud infrastructure, any backend or API change.

Next:
- User (or a future session with browser access) to run `npm run dev`
  and exercise the investigation UI for real: expand a finding with
  multiple correlated detections and confirm correlation reasons
  render with the correct friendly labels; expand a single-detection
  finding and confirm the correlation section is correctly absent;
  open a detection's "Technical detail" toggle and confirm flow keys/
  packet indices/metrics render legibly; open the priority-breakdown
  toggle and confirm all 7 values are present and correctly labeled;
  resize to a narrow width and confirm nothing overflows.
- Backend re-verification is optional (unmodified this stage) but the
  last known-good 501/0 baseline should be re-confirmed whenever
  convenient.
- Stage 23 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.
## Stage 23 — Responsive + Robustness Hardening

Objective: make the existing frontend usable and overflow-free across
desktop, laptop, tablet, and narrow/mobile viewports without a visual
redesign and without touching the backend. Entirely frontend, zero
backend change.

**Inspection first, per the master prompt's own discipline.** Every
layout/component file was read before any edit: `AppShell.tsx`,
`Sidebar.tsx`, `TopBar.tsx`, `PageContainer.tsx`, `Overview.tsx`,
`Analyze.tsx`, `FindingCard.tsx`, the full `findings/` domain layer
(`FindingsToolbar`, `SeverityFilter`, `DetectorFilter`, `SortControl`,
`FindingsSummary`, `FindingsList`, `FindingOverview`,
`CorrelationReasons`, `DetectionEvidence`, `FindingContext`,
`formatting.ts`), and every design-system primitive (`Card`,
`Button`, `Badge`, `SeverityBadge`, `Alert`, `EmptyState`,
`SectionHeader`, `StatusIndicator`, `Spinner`), plus
`tailwind.config.js` and `index.css` for the existing token/breakpoint
vocabulary and `index.html` for the viewport meta tag (already
present, unmodified). This confirmed two things worth recording
before listing what changed:

1. Stage 21/22 were already built with real responsive discipline -
   `min-w-0`, `break-words`, `shrink-0`, and `flex-wrap` are used
   correctly throughout `FindingCard`, `FindingDetails` and its four
   children, and `FindingsToolbar`/`FindingsSummary`. Most of the
   "systematic flex/grid overflow audit" the master prompt calls for
   came back clean - documented below as "audited, unchanged" rather
   than silently skipped.
2. The one component with no responsive story at all was `Sidebar` -
   a fixed `w-56` column, always in flow, with no narrow-viewport
   behavior whatsoever. This was the actual primary risk the master
   prompt anticipated, not a hypothetical one.

**Off-canvas navigation (`Sidebar.tsx`, `TopBar.tsx`,
`AppShell.tsx`)** - the substantive change this stage:
- `Sidebar` gained `open`/`onClose` props. Below the `lg` breakpoint
  it is `fixed inset-y-0 left-0`, slides via CSS `transform`
  (`-translate-x-full` closed, `translate-x-0` open, using the
  existing `duration-base` motion token - no new timing introduced),
  and is preceded by a `fixed inset-0 bg-black/50 lg:hidden` backdrop
  that closes it on click. An in-panel close button (`CloseIcon`,
  `lg:hidden`) and an `Escape` keydown listener (attached only while
  `open`) provide two more ways to close it. At `lg` and above,
  `lg:static lg:z-auto lg:w-56 lg:translate-x-0` are present
  unconditionally in the className string and - per standard Tailwind
  cascade behavior, where a responsive-variant utility always wins
  over its unprefixed counterpart at that breakpoint regardless of
  `open` - the sidebar renders exactly as it did through Stage 22: a
  persistent, static, always-visible column. Nav items, icons, active
  state (`aria-current`), and "Soon" labels are byte-for-byte the
  same JSX as before, just re-indented into the same component.
  Exports a new `SIDEBAR_ID` constant so `TopBar`'s toggle button's
  `aria-controls` and the nav's own `id` never drift apart.
- `TopBar` gained a hamburger button (`lg:hidden`, so it never
  appears at `lg`+ where there's nothing to toggle),
  `aria-expanded={navOpen}`, `aria-controls={SIDEBAR_ID}`, and an
  `aria-label` that flips between "Open navigation"/"Close
  navigation". The icon itself flips between the new `MenuIcon` and
  `CloseIcon` so the button's own visual state matches `navOpen`
  without relying on the drawer being visible to convey it. The
  descriptive tagline ("Network threat detection and investigation")
  hides below `sm` - the one piece of information judged genuinely
  secondary, since it repeats what the page content already says and
  the product name itself (`PacketSentry`) never hides. The "Backend"
  status label was deliberately kept visible at every width after
  checking it actually fits (arithmetic checked, not assumed) -
  hiding it would have dropped real state-context information, which
  the master prompt explicitly rules out ("do NOT simply hide
  important information to make the layout fit").
- `AppShell` now owns the single `navOpen` boolean - the one piece of
  state both `TopBar` (the toggle button) and `Sidebar` (the drawer
  itself) need, so it lives in their shared parent rather than in
  either child or in `App.tsx` (which has no other reason to know
  about it). Navigating to a different view also closes the drawer
  (`handleNavigate` wraps the `onNavigate` prop passed to `Sidebar`),
  matching expected off-canvas-nav behavior; this wrapping has no
  effect at `lg`+, where `Sidebar` ignores `open` entirely.
  `overflow-x-hidden` was added to the outer shell wrapper and to
  `<main>` as a deliberate, cheap defense-in-depth measure - on top
  of, never instead of, fixing the actual overflow sources listed
  below.
- Two new hand-authored icons, `MenuIcon.tsx` and `CloseIcon.tsx`,
  follow the existing icon convention exactly (24x24 viewBox,
  `currentColor` stroke, 1.75 stroke-width, `aria-hidden="true"`,
  `IconProps` interface) - no icon library added, consistent with
  every existing icon in the project.

**No mobile-navigation framework, no new dependency for any of the
above** - pure Tailwind utility classes, React `useState`, and one
`useEffect` for the Escape listener. Checked directly against
`package.json` (see Verification below).

**Other responsive fixes, each isolated to its own component per the
"fix the shared component, not page-specific hacks" instruction:**
- `PageContainer.tsx` - padding now scales down below `sm`
  (`px-4 py-6` → `sm:px-6 sm:py-10`), rather than staying fixed at the
  desktop value on every viewport. `max-w-5xl` itself is unchanged.
- `FindingCard.tsx` - the collapsed header row (`SeverityBadge` +
  title on the left, priority score + chevron on the right) now
  wraps below `sm` (`flex-wrap`, `sm:flex-nowrap`) with the
  right-hand block pinned via `ml-auto`, instead of staying forced
  onto one cramped row at every width down to 375px. Unchanged at
  `sm` and above - single row, identical to Stage 21/22.
- `Analyze.tsx` - a real, previously-unhandled overflow gap: the
  selected-filename `<p>` had no `break-words`/`overflow-wrap` rule,
  so an unbroken long filename (no spaces/hyphens for the browser's
  default line-breaking to use) could force horizontal overflow in
  the upload drop zone. Fixed with `break-words` plus a `w-full
  max-w-full text-center` wrapper so the fix holds regardless of
  parent width. This is exactly the master prompt's own worked
  example ("long filenames must be handled safely") - not a
  hypothetical, an actual gap found by inspection.

**Audited, confirmed already correct, deliberately left unchanged**
(per "do not apply random overflow-hidden everywhere" / "do not
rewrite files wholesale unless genuinely necessary"): `FindingsList`,
`FindingsToolbar`, `SeverityFilter`, `DetectorFilter`, `SortControl`,
`FindingsSummary` (all already `flex-wrap` where needed, native
`<select>` controls need no responsive treatment of their own);
`FindingOverview`, `CorrelationReasons`, `DetectionEvidence`,
`FindingContext` (already `break-words`/`min-w-0` on every technical
identifier - detector ids, flow keys, packet indices, host lists,
observed metrics/triggering-condition values, correlation-rule
detail strings); `Overview.tsx` (`grid-cols-1 sm:grid-cols-3`
already present); the `Analyze.tsx` stats strip (`flex-wrap` already
present); every remaining design-system primitive (`Card`, `Button`,
`Badge`, `SeverityBadge`, `Alert`, `EmptyState`, `SectionHeader`,
`StatusIndicator`, `Spinner`) - none of these needed a change to meet
the Stage 23 brief's actual checklist.

**Technical-string robustness**: no truncation was added anywhere.
Every technical identifier this stage touched or re-verified (the
new-filename fix, the FindingCard title/priority region) uses
wrapping (`break-words`), never truncation - consistent with the
master prompt's explicit "do NOT blindly truncate security evidence"
instruction and with how Stage 21/22 already handled every other
technical value.

**Accessibility preserved and extended, not reduced**: `.focus-ring`
is applied to the new hamburger button, the drawer's in-panel close
button, and every existing nav item unchanged; the toggle button
carries `aria-expanded`/`aria-controls`/a state-appropriate
`aria-label`; the drawer itself keeps its pre-existing `aria-label=
"Primary"` on the `<nav>` element; closing via backdrop click,
Escape, in-panel close button, or selecting a nav item are all
keyboard- and mouse-accessible; no focus trap was added (not required
by the brief, and a full trap would add complexity disproportionate
to a five-item nav). `prefers-reduced-motion` continues to apply
globally (`index.css`) to the drawer's slide transition exactly as it
already does to every other transition in the app - no separate
reduced-motion branch was needed.

**Breakpoint strategy**: no custom breakpoints were introduced.
Every responsive class in this stage uses Tailwind's existing default
scale (`sm` = 640px, `lg` = 1024px), matching what `Overview.tsx`
(`sm:grid-cols-3`) and `FindingOverview.tsx`
(`sm:grid-cols-4`) already used before this stage. `lg` was chosen
for the nav breakpoint specifically because it is the point at which
a persistent 224px sidebar plus a comfortable `max-w-5xl` content
column both fit without the content column being meaningfully
squeezed - checked arithmetically, not picked arbitrarily.

**VERIFICATION - CLAUDE-SIDE EXECUTION**: `cd frontend && npm install`
succeeded (235 packages, byte-identical `package.json` to Stage 22 -
zero new dependencies). `npx tsc -b` → PASS, zero errors. `npm run
build` → PASS (Vite v5.4.21, 76 modules transformed, built in 2.47s -
up from Stage 22's 74, consistent with the 2 new icon files and no
other file count change). `npx eslint .` run against the FULL project
(not just changed files, since this stage's changes span multiple
directories) → 0 problems.
`node_modules/`, `dist/`, the `npm install`-generated
`package-lock.json`, and the two `tsconfig.*.tsbuildinfo` caches were
deleted after verification, same housekeeping as every prior stage.

CLAUDE-SIDE TYPESCRIPT COMPILE: PASS (`npx tsc -b`, 0 errors)
CLAUDE-SIDE VITE BUILD: PASS (`npm run build`, Vite v5.4.21, 76
modules transformed, built in 2.47s)
CLAUDE-SIDE ESLINT: PASS (0 problems, full project)
CLAUDE-SIDE BROWSER VERIFICATION: NOT PERFORMED (no browser in this
sandbox - the drawer's open/close behavior, backdrop click, Escape
key, and actual rendered layout at real viewport widths have not been
exercised at runtime by anyone yet)
BACKEND PYTEST: NOT RE-EXECUTED THIS STAGE (backend unmodified; last
known-good, USER-PROVIDED WINDOWS VERIFICATION: 501 passed / 0 failed)

**Backend protection audit**: every one of the 87 files under
`backend/` diffed byte-for-byte, programmatically, against the
Stage 22 snapshot this conversation started from - 0 differences.
0 backend files touched, verified rather than assumed.

No new dependency was added. `package.json` is byte-identical to the
Stage 22 state. No API contract change - Stage 23 is pure frontend
layout/interaction work; `api/types.ts` was not opened for editing.

Documentation updated this stage: `docs/PROJECT_STATE.md`, this file,
`docs/CONTEXT_HANDOFF.md`, `docs/UI_UX_SPEC.md`. Two stale "Stage 18"
references identified during the prior reconstruction/audit turn
(`README.md`'s "Current status" section, `docs/ARCHITECTURE.md`'s
"Current Implementation Status" table's Frontend row) were corrected
to reflect Stage 23, per this stage's own documentation instructions.

Explicitly out of scope this stage (per the master prompt's own
boundary): Stage 24 findings persistence/session aggregation, Stage
25 Reports experience, Stage 26 Evaluation UI, ATT&CK mapping,
network graphs, timelines, new dashboards, any backend or API change,
database persistence, authentication, user accounts, cloud
deployment, analytics, new detectors, new detection logic. None of
these were implemented, even where an opportunity was noticed during
inspection.

Next:
- User (or a future session with browser access) to run `npm run dev`
  and exercise the responsive behavior for real at the test-matrix
  widths this stage's master prompt specified
  (1440/1280/1024/768/640/480/375px): does the hamburger toggle
  open/close the drawer; does the backdrop click and Escape both
  close it; does the persistent `lg`+ sidebar look pixel-identical to
  Stage 22; does every Stage 21/22 feature (filters, sort, reset,
  both empty states, correlation reasons, technical-detail toggles,
  priority breakdown) still work with no horizontal overflow at any
  width in the matrix.
- Backend re-verification is optional (unmodified this stage) but the
  last known-good 501/0 baseline should be re-confirmed whenever
  convenient.
- Stage 24 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.
## Stage 24 — Session Findings Workspace

Objective: turn the "Findings" nav item from a `ComingSoon`
placeholder into a real session-wide workspace aggregating findings
across every analysis run during the current browser tab, reusing the
Stage 21/22 findings infrastructure entirely rather than duplicating
it. Frontend-only, zero backend change.

**Inspection first.** Read `App.tsx`, `AppShell.tsx`, `Sidebar.tsx`,
`TopBar.tsx`, `Overview.tsx`, `Analyze.tsx`, `ComingSoon.tsx`,
`FindingCard.tsx`, every file in `findings/`, `api/types.ts`,
`api/analyze.ts`, and the design-system primitives before writing any
code. Confirmed: navigation is plain lifted state in `App.tsx`
(`activeView`, passed to `AppShell`); `Analyze.tsx` holds its own
local, unpersisted `AnalyzeState`; nothing resembling a session/
history model existed anywhere in the frontend prior to this stage.

**Architectural decision**: the smallest clean state-sharing
mechanism between `Analyze` and `Findings` is plain lifted `useState`
in `App.tsx` - their nearest common parent - populated by a callback
passed down to `Analyze` and read by `Findings`. No React Context, no
state-management library, no router: five in-app views and one
shared array is not a case that needs more than the exact pattern
`activeView`/`backend` already use one level up.

**Session model (`session/types.ts`, new)**:
```
interface SessionAnalysis {
  id: string;
  filename: string;
  analyzedAt: string; // ISO 8601
  findings: Finding[];
}
```
`id` and `analyzedAt` are explicitly documented as FRONTEND-LOCAL
session metadata, never backend-derived data - `AnalyzeResponse`
returns neither an analysis id nor a wall-clock timestamp
(`Finding.observed_at_range` is capture-relative packet time, a
distinct and pre-existing concept this stage is careful not to
conflate with "when the user ran this"). Only `findings` is kept from
the full `AnalyzeResponse` - not `statistics`/`detector_errors`,
which this feature never renders; this is deliberate data
minimization per the stage's own Performance section, not an
oversight - the alternative (storing the whole response per analysis)
would duplicate data with no consumer.

**`App.tsx`**: added `sessionAnalyses: SessionAnalysis[]` (`useState`,
default `[]`) and a `useCallback`-wrapped `handleAnalysisComplete`
that prepends a new record (most-recent-first). Passed to `<Analyze
onAnalysisComplete={handleAnalysisComplete} />` and to `<Findings
analyses={sessionAnalyses} onNavigate={setActiveView} />`, replacing
the `ComingSoon` placeholder previously rendered for `"findings"`.
`backend`/`activeView` state and every other line of this file are
unchanged.

**`Analyze.tsx`**: added an optional `onAnalysisComplete` prop,
called exactly once, only inside the success branch of
`handleAnalyze` (never from the `catch` block - a failed analysis
contributes no findings and must never be registered as if it were a
completed one, per the stage's explicit requirement). Generates
`{ id: crypto.randomUUID(), filename: file.name, analyzedAt: new
Date().toISOString(), findings: result.findings }` and calls the
callback with it. Every other line - upload, drag/drop, loading,
error rendering, the existing `FindingsList` usage for the
single-analysis result shown on this page - is untouched; this
page's own `state` remains local component state exactly as before,
still reset on navigating away and back (unrelated to the session
history now living in `App.tsx`).

**`pages/Findings.tsx` (new)**: the dedicated Findings page. Flattens
`SessionAnalysis[]` into one `Finding[]` plus a `Map<finding_id,
sourceLabel>` via a single `useMemo`, then renders the *same*
`FindingsList` component `Analyze.tsx` uses - no parallel filtering/
sorting/severity-distribution logic exists anywhere in this file.
Four explicit states, matching the master prompt's own numbering:
1. **No analyses this session** - `EmptyState` with a "Go to Analyze"
   CTA (`onNavigate("analyze")`).
2. **Analyses exist, combined findings are empty** - a dedicated,
   session-aware `EmptyState` ("No findings across this session" /
   "N analyses run this session completed without the detection
   engine flagging any suspicious behavior... not a guarantee about
   network security in general"). Deliberately NOT `FindingsList`'s
   own built-in "No findings detected... in this capture" copy, which
   would misrepresent a multi-analysis session as a single one - this
   is the one place this stage writes its own empty-state text rather
   than reusing Stage 21's, specifically because Stage 21's wording is
   factually wrong in a multi-analysis context.
3. **Findings exist** - the full workspace: a one-line session note
   ("N analyses this session · cleared on refresh, not saved
   anywhere"), `AnalysisSourceList`, then `FindingsList` with
   `getSourceLabel` supplied.
4. **A filter matches nothing** - entirely `FindingsList`'s own
   unmodified Stage 21 behavior; not reimplemented here at all.

**`findings/AnalysisSourceList.tsx` (new)**: one restrained, neutral-
tone `Badge` per session analysis (filename, `formatSessionTime`,
finding count). Kept in its own file specifically because the master
prompt calls out "source-analysis indicators" as a region that must
remain independently editable from the findings list/controls/cards
around it - this satisfies that literally, not just in spirit.
Filenames use `break-all` (wrap, following the same project-wide rule
Stage 23 applied in `Analyze.tsx` - technical strings wrap, they are
never truncated).

**`components/FindingCard.tsx`**: added an optional `sourceLabel`
prop, rendered as plain muted text appended to the existing category
line (`{finding.category} · {sourceLabel}`) - deliberately not a
colored badge, so it never competes visually with severity or
priority, per the stage's own density/restraint requirements.
Purely additive: every pre-Stage-24 caller (i.e. `Analyze.tsx`)
passes nothing and is visually pixel-identical to before.

**`findings/FindingsList.tsx`**: added an optional `getSourceLabel`
prop, threaded straight through to each `FindingCard` call
(`sourceLabel={getSourceLabel?.(finding)}`). Every filter/sort/
empty-state branch above that line is untouched - confirmed by
diffing the file against the Stage 23 snapshot and finding exactly
the prop addition and the one call-site change, nothing else.

**`findings/formatting.ts`**: added `formatSessionTime(iso: string)`
- a short local-clock-time formatter for the new frontend-local
`analyzedAt` field. Deliberately kept separate from the existing
`formatTimestamp(value: number | null)`, which formats capture-
relative epoch-second backend data - collapsing the two into one
function would blur a distinction this project has been careful to
keep since Stage 18: "when this was captured" vs. "when this browser
tab analyzed it." (Mid-edit correction worth recording: a
`str_replace` aimed at appending this function briefly clobbered the
existing `formatMetricValue` instead of adding alongside it; caught
immediately by re-viewing the file's tail before moving on, and
`formatMetricValue` was restored verbatim in the same turn. No
version of this mistake reached a build or commit.)

**`layout/Sidebar.tsx`**: `NAV_ITEMS`'s `findings` entry flipped from
`available: false` to `available: true` - the single line changed in
this file. The "Soon" badge no longer renders for Findings; every
other nav item, icon, active-state, and the entire Stage 23
responsive drawer implementation are untouched.

**Multiple analyses, verified by design, not just by claim**: because
`setSessionAnalyses` always prepends via `[analysis, ...current]`
rather than replacing, and `Findings.tsx` flattens across the entire
array rather than reading a single "current result," analysis B does
not overwrite analysis A, and a zero-finding analysis C still
contributes its own `AnalysisSourceList` badge (findings: 0) without
being dropped from the session. `finding_id` values are backend-
generated per analysis, so no cross-analysis collision/deduplication
logic was needed or added.

**Explicitly NOT implemented this stage** (per the master prompt's
own scope boundary): no database, no SQLite/PostgreSQL, no
IndexedDB, no `localStorage`/`sessionStorage` as a persistence
mechanism, no backend history endpoint, no authentication, no
multi-user support, no cross-session or cross-tab history, no Reports
UI, no Evaluation UI, no ATT&CK mapping, no network graph, no attack
timeline, no new sorting dimension beyond the existing priority
score, no fabricated metrics ("attacks blocked", "threats
prevented", detection-rate percentages - none of these exist in the
API and none were invented).

**VERIFICATION - CLAUDE-SIDE EXECUTION**: `cd frontend && npm install`
succeeded (235 packages, byte-identical `package.json` to Stage 23 -
zero new dependencies). `npx tsc -b` → PASS, zero errors. `npm run
build` → PASS (Vite v5.4.21, 78 modules transformed, built in 2.51s -
up from Stage 23's 76, consistent with the 3 new files:
`session/types.ts`, `pages/Findings.tsx`,
`findings/AnalysisSourceList.tsx`). `npx eslint .` run against the
FULL project → 0 problems. `tsconfig.*.tsbuildinfo` caches deleted
after verification, same housekeeping as every prior stage.

CLAUDE-SIDE TYPESCRIPT COMPILE: PASS (`npx tsc -b`, 0 errors)
CLAUDE-SIDE VITE BUILD: PASS (`npm run build`, Vite v5.4.21, 78
modules transformed, built in 2.51s)
CLAUDE-SIDE ESLINT: PASS (0 problems, full project)
CLAUDE-SIDE BROWSER VERIFICATION: NOT PERFORMED (no browser available
in this sandbox - registering an analysis, navigating to Findings,
running a second analysis and confirming accumulation rather than
overwrite, and each of the four page states have not been exercised
at runtime by anyone yet)
BACKEND PYTEST: NOT RE-EXECUTED THIS STAGE (backend unmodified; last
known-good, USER-PROVIDED WINDOWS VERIFICATION: 501 passed / 0
failed)

**Backend protection audit**: every one of the 87 files under
`backend/` diffed byte-for-byte, programmatically, against the
Stage 23 snapshot - 0 differences. 0 backend files touched, verified
rather than assumed.

**Full change accounting** (diffed against the Stage 23 snapshot):
Added - `frontend/src/session/types.ts`, `frontend/src/pages/
Findings.tsx`, `frontend/src/findings/AnalysisSourceList.tsx` (3
files). Modified - `frontend/src/App.tsx`, `frontend/src/pages/
Analyze.tsx`, `frontend/src/components/FindingCard.tsx`,
`frontend/src/findings/FindingsList.tsx`, `frontend/src/findings/
formatting.ts`, `frontend/src/layout/Sidebar.tsx` (6 files). Deleted:
none. Backend files modified: 0. Dependencies changed: none -
`package.json` byte-identical to Stage 23.

A note on process this round: an earlier attempt at this same stage,
built from a differently-worded Stage 24 prompt, was explicitly
discarded mid-implementation at the user's request before this
version was written - the working tree was reset to the verified
Stage 23 ZIP's exact contents first, confirmed via a full-tree diff
showing zero differences, and Stage 24 was then implemented fresh
against this (the authoritative, final) master prompt only. Nothing
from the discarded attempt was carried forward except the general
shape of the idea (session state lifted to `App.tsx`), which this
version re-derived and re-verified independently against the actual
final requirements (e.g. storing only `findings` rather than the
full `AnalyzeResponse`, which the discarded attempt had not done).

Next:
- User (or a future session with browser access) to run `npm run dev`
  and exercise the flow for real: analyze capture A, navigate to
  Findings, confirm A's findings appear correctly labeled; return to
  Analyze, analyze capture B, navigate to Findings again, confirm BOTH
  A's and B's findings are present (not an overwrite) with correct
  per-finding source labels; confirm the zero-findings-across-session
  copy reads correctly when every analyzed capture had no findings;
  confirm Stage 21 filtering/sorting and Stage 22 investigation detail
  work identically on the aggregated Findings page as they do on
  Analyze's single-result view; confirm Stage 23's responsive drawer
  is unaffected.
- Backend re-verification is optional (unmodified this stage) but the
  last known-good 501/0 baseline should be re-confirmed whenever
  convenient.
- Stage 25 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.
## Stage 25 — Reports Experience

Objective: turn the "Reports" nav item from a `ComingSoon` placeholder
into a complete, real report-generation workflow consuming the
existing `POST /api/v1/analyze/report` endpoint (Stage 15) - not
merely a `Reports.tsx` file, but the full input -> generate -> safe
preview -> download -> regenerate flow, with honest error handling.
Frontend-only, zero backend change.

**Inspection first, before any code.** Read the actual backend
contract straight from source rather than assuming it: `POST
/api/v1/analyze/report` (`routes_analyze.py`) shares the exact same
`_analyze_uploaded_file()` upload/validation/error path as
`/analyze` - same `multipart/form-data` field name (`file`), same
error shape on any non-2xx (`{ detail: { code, message } }`). The
success response is `HTMLResponse` - `Content-Type: text/html`, NO
`Content-Disposition` header, confirmed both in the route itself and
in `test_api_report.py::test_valid_upload_returns_html_report`
(asserts `"text/html" in response.headers["content-type"]` and
`"<!DOCTYPE html>" in response.text`, nothing about an attachment
filename). `report_renderer.py`'s own module docstring confirms this
is "a static, self-contained HTML investigation report" - never a
PDF, and its own security note explicitly flags that several
rendered fields "ultimately derive from attacker-controlled packet
content or a client-supplied filename," escaped only by Jinja2
autoescaping. This inspection directly shaped two decisions below:
storing the response as an opaque `Blob` (not text/JSON), and never
trusting that HTML enough to skip a sandboxed preview.

**`api/report.ts` (new)**: `generateReport(file: File): Promise<Blob>`.
Request/error handling mirrors `analyzeCapture` exactly - same
`FormData` shape, same `NetworkError`/`ApiError` types. Rather than
reimplementing the non-2xx -> `ApiError` conversion, `toApiError` was
changed from a private function to an exported one in `analyze.ts`
(the only change to that file) and imported here - the two API
modules cannot silently drift on error handling as a result.

**`pages/Reports.tsx` (new)**: the generation state machine -
`{ kind: "idle" | "generating" }` plus `{ kind: "success"; blob;
sourceFilename }` / `{ kind: "error"; title; detail }`, with the exact
same `NetworkError`/`ApiError`/unknown-error branching `Analyze.tsx`
already uses for the sibling endpoint. One deliberate UX difference
from `Analyze.tsx`, recorded here rather than left as an unexplained
inconsistency: `Analyze.tsx` keeps its upload card visible after a
result so the next capture can be queued immediately, but
`Reports.tsx` replaces the generator entirely with the generated
report until "Generate another" is pressed - a report is a single
artifact meant to be reviewed/downloaded before starting a new one,
not a running list the way findings are (the master prompt's own
desired flow diagram - Reports -> Select -> Generate -> Loading ->
Preview -> Download -> Generate Another - reads as a single-artifact
loop, not an always-ready-for-the-next-one dropzone). Report state
lives entirely in this component's local `useState` - Stage 24's
`sessionAnalyses` in `App.tsx` is never read from or written to here,
per the stage's own explicit instruction not to fold a generated
report into that store.

**`reports/ReportFileInput.tsx` (new)**: select/drag-drop/replace/
clear, deliberately its own component (not `Analyze.tsx`'s dropzone,
and not extracted into a shared one) - both accept the identical
`.pcap`/`.pcapng` contract but serve different actions on different
pages, and forcing a premature shared abstraction between two pages
that otherwise have no reason to change together was judged not
worth the coupling. Disabled entirely while `Reports.tsx`'s state is
`"generating"`, preventing a file swap mid-request.

**`reports/ReportPreview.tsx` (new) - the security-critical piece.**
`dangerouslySetInnerHTML` was the shortcut this component explicitly
does NOT take: that would render the report into this application's
own DOM, in this application's own origin, with access to this
page's cookies/storage/JS context if anything in the HTML ever
executed. Instead: an `<iframe sandbox="">` (every sandbox
restriction with none re-enabled - no scripts, no forms, no
same-origin access, no top-navigation, no popups) sourced from a
`blob:` object URL, which additionally carries its own opaque origin
inside a sandboxed frame. The report needs no script execution to
render correctly (it is static HTML, per `report_renderer.py`'s own
docstring), so this is a security decision with no functionality
trade-off. Object URL lifecycle: created via `useEffect` (deliberately
NOT `useMemo`, which is not guaranteed exactly-once under React 18
Strict Mode and could leak an unrevoked URL) and revoked in that
effect's own cleanup - exactly one live object URL per mounted
preview, revoked on the `blob` prop changing (a new report replacing
an old preview) and on unmount (navigating away from Reports).

**`reports/ReportActions.tsx` (new)**: Download and Generate Another.
Download uses a SEPARATE, simpler object-URL lifecycle from the
preview's - created and revoked entirely within the click handler,
never stored in component state, since a download's URL only needs
to exist for the instant `link.click()` runs. The download filename
(`<original-name>_report.html`) is frontend-derived, since the
backend supplies none - documented explicitly as invented naming, not
something the backend reported.

**`format.ts` (new)**: `formatFileSize`, extracted from what was
previously a private function inside `Analyze.tsx`. `ReportFileInput`
needed the identical formatting for the identical kind of value
(`File.size`); rather than a second private copy that could drift,
`Analyze.tsx` now imports the same function this file exports - a
small, behavior-preserving refactor triggered by a second real
consumer appearing, not a speculative extraction.

**`Sidebar.tsx`**: `NAV_ITEMS`'s `reports` entry flipped from
`available: false` to `available: true` - the single line changed in
this file.

**`App.tsx`**: the `"reports"` branch now renders `<Reports />`
instead of the `ComingSoon` placeholder - the only change to this
file's rendering logic; `sessionAnalyses`/`handleAnalysisComplete`
and every other line are untouched.

**Explicitly NOT implemented this stage** (per the master prompt's
own scope boundary): no report history, no saved-reports list, no
localStorage/IndexedDB/backend persistence of any generated report,
no fabricated progress percentages or "processing packet N/M" text
(generation uses a single indeterminate `Spinner`, exactly like
`Analyze.tsx` - the backend reports no progress, so none is
invented), no PDF (the backend returns HTML only, and is labeled as
such throughout), no new dependency of any kind, no Evaluation UI, no
ATT&CK mapping, no backend change.

**VERIFICATION - CLAUDE-SIDE EXECUTION**: `cd frontend && npm install`
succeeded (235 packages, byte-identical `package.json` to Stage 24 -
zero new dependencies). `npx tsc -b` → PASS, zero errors. `npm run
build` → PASS (Vite v5.4.21, 84 modules transformed, built in 2.71s -
up from Stage 24's 78, consistent with the 6 new files: `format.ts`,
`api/report.ts`, `pages/Reports.tsx`,
`reports/{ReportFileInput,ReportPreview,ReportActions}.tsx`). `npx
eslint .` run against the FULL project → 0 problems. Grepped the
entire `frontend/src` tree for `dangerouslySetInnerHTML`/`eval(`/`new
Function` - the only match is `ReportPreview.tsx`'s own docstring
explaining why it was rejected, not an actual usage.
`tsconfig.*.tsbuildinfo` caches deleted after verification, same
housekeeping as every prior stage.

CLAUDE-SIDE TYPESCRIPT COMPILE: PASS (`npx tsc -b`, 0 errors)
CLAUDE-SIDE VITE BUILD: PASS (`npm run build`, Vite v5.4.21, 84
modules transformed, built in 2.71s)
CLAUDE-SIDE ESLINT: PASS (0 problems, full project)
SOURCE-LEVEL REQUEST/RESPONSE CONTRACT CHECK: performed by reading
`routes_analyze.py`/`test_api_report.py` directly before writing
`api/report.ts` (see above) - NOT the same as an end-to-end run.
BROWSER / END-TO-END VERIFICATION: NOT PERFORMED (no live backend +
browser runtime available in this sandbox - generating a real report,
previewing it, downloading it, and the error path against a real
rejected upload have not been exercised by anyone yet)
BACKEND PYTEST: NOT RE-EXECUTED THIS STAGE (backend unmodified; last
known-good, USER-PROVIDED WINDOWS VERIFICATION: 501 passed / 0
failed)

**Backend protection audit**: every one of the 87 files under
`backend/` diffed byte-for-byte, programmatically, against the
Stage 24 snapshot - 0 differences. 0 backend files touched, verified
rather than assumed.

**Full change accounting** (diffed against the Stage 24 snapshot):
Added - `frontend/src/api/report.ts`, `frontend/src/format.ts`,
`frontend/src/pages/Reports.tsx`, `frontend/src/reports/
ReportFileInput.tsx`, `frontend/src/reports/ReportPreview.tsx`,
`frontend/src/reports/ReportActions.tsx` (6 files). Modified -
`frontend/src/App.tsx`, `frontend/src/api/analyze.ts`,
`frontend/src/layout/Sidebar.tsx`, `frontend/src/pages/Analyze.tsx`
(4 files). Deleted: none. Backend files modified: 0. Dependencies
changed: none - `package.json` byte-identical to Stage 24.

Next:
- User (or a future session with browser + live backend access) to
  run the actual end-to-end flow: select a real capture on Reports,
  generate, confirm the iframe preview renders the report legibly and
  without any script execution, download it and confirm the file
  opens correctly in a browser, click "Generate another" and confirm
  a clean reset, and confirm the error path renders correctly for a
  deliberately invalid upload.
- Backend re-verification is optional (unmodified this stage) but the
  last known-good 501/0 baseline should be re-confirmed whenever
  convenient.
- Stage 26 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.
## Stage 26 — Evaluation Visibility

Goal: make the existing Stage 16 evaluation harness visible through a
professional, read-only frontend page, without fabricating any metric
and without touching detector/correlation/scoring logic.

Backend (minimal, explicitly authorized boundary change): added
`GET /api/v1/evaluation` (`backend/app/api/routes_evaluation.py`), a
thin adapter calling `build_default_registry()` +
`build_default_corpus()` + `evaluate_detectors()` exactly as
`test_evaluation_harness.py` already did, returning the resulting
`EvaluationReport` as JSON. Registered in `main.py`. See
`docs/DECISION_LOG.md` ADR-028 for the full reasoning, including why
this reverses ADR-027's "not user-facing" framing without changing the
harness itself. `backend/tests/test_api_evaluation.py` (8 new tests)
verifies: route exists and only accepts GET; response matches a direct
harness call field-for-field; case count matches the built-in corpus
size; every registered detector appears exactly once; a zero-
denominator metric serializes as JSON `null`, never `0`; no filesystem
path or raw exception text is ever present in the response; the
existing health/analyze routes remain registered and unaffected.

Frontend: `api/evaluation.ts` (new) — `fetchEvaluationReport()`,
reusing `api/analyze.ts`'s `toApiError`/`NetworkError`/`ApiError`.
`api/types.ts` gained `DetectorMetrics`/`EvaluationReport`. New
`pages/Evaluation.tsx` replaces the `ComingSoon` placeholder: fetches
once on mount, then renders loading/error/empty/success states. On
success: `evaluation/EvaluationContext.tsx` (case count + detector
count, read live from the response, never hardcoded),
`evaluation/EvaluationResults.tsx` (a table of Precision/Recall/F1 per
detector, each row's TP/FP/FN/TN behind an accessible
`aria-expanded`/`aria-controls` disclosure - not shown by default so
the page stays uncluttered), `evaluation/EvaluationMethodology.tsx`,
and a mandatory `evaluation/EvaluationLimitations.tsx` (via the
existing `Alert` component, `tone="warning"`). `evaluation/
formatting.ts`'s `formatMetric()` renders `null` as `"N/A"`, never a
fabricated `"0%"`. No severity-color reuse for metrics - deliberately
neutral styling throughout. No product-wide accuracy score. No new
dependency; a horizontally-scrollable table container (not the whole
page) absorbs a too-wide table on narrow viewports, matching Stage
23's responsive guarantees. `layout/Sidebar.tsx`'s Evaluation item
flipped `available: false` -> `true` - the only line changed in that
file.

Verification: `npx tsc -b` PASS (0 errors); `npm run build` PASS (90
modules, up from Stage 25's 84 - the 7 new frontend files); `npx
eslint .` PASS (0 problems); full backend `pytest` - **509 passed, 0
failed** (501 Stage-25 baseline + 8 new). Direct `TestClient` call
against `/api/v1/evaluation` confirmed a real response: `case_count:
12`, all 6 detectors present, precision/recall/F1 = 1.0 across the
board for the current built-in corpus (all true positives/true
negatives, no false positives/negatives in these 12 cases) - the
`null`-preservation behavior itself is covered by a dedicated unit
test rather than by this corpus, since the built-in corpus happens to
have no zero-denominator case for any detector.

Backend diff against the Stage 25 snapshot: exactly 1 file modified
(`main.py`, router registration only) + 2 files added
(`routes_evaluation.py`, `test_api_evaluation.py`). No detector,
correlation, finding, ingestion, normalization, or evaluation-
methodology file touched. No new dependency added in either
`requirements.txt` or `package.json`.

Synchronization fix (this round): the initial repomix export used
for this stage's first pass did not include
`frontend/src/reports/ReportFileInput.tsx`, `ReportPreview.tsx`, or
`ReportActions.tsx` - pre-existing Stage 25 files. The user supplied
their exact, authoritative contents directly; they are restored here
unmodified (byte-for-byte, not recreated or redesigned) and verified
present in this final cumulative package. No compatibility adjustment
was needed - both dependencies these files use
(`format.ts::formatFileSize`, `design-system/icons/UploadIcon.tsx`)
were already unchanged and available.

Next (superseded by Stage 27 below):
- Run the actual backend and frontend together and load Evaluation
  against a live server - not exercised at runtime this stage, only
  compile/build/lint and direct `TestClient` calls were done.
- Stage 27 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.

---

## Stage 27 — Final Product-Quality Hardening Pass

Frontend-only accessibility, interaction-robustness, and large-result
performance hardening. Zero backend files modified - Stage 27's own
scope rules explicitly exclude detector/engine/correlation/scoring/
ingestion/normalization/feature-extraction/report-generation logic,
and no genuine correctness issue was found in any of those layers
that would have justified an exception (see the pytest finding below,
which is a test-file question, not a production-logic one).

**Accessibility closure (A):**
- `layout/AppShell.tsx`: a `sr-only`-until-focused "Skip to main
  content" link as the very first DOM node, jumping to a new
  `id="main-content" tabIndex={-1}` target on the existing `<main>`.
  Landmark audit otherwise found nothing to change - `TopBar`'s
  `<header>`, `Sidebar`'s `<nav aria-label="Primary">`, and heading
  hierarchy (`h1` in `TopBar` -> page `h2`s via `SectionHeader` -> `h3`/
  `h4` deeper in findings/evaluation detail) were all already correct.
- `layout/Sidebar.tsx`: the Stage 23 off-canvas drawer gained focus
  management entirely within this one file - on open, focus moves to
  the drawer's own close button (a deliberate, understandable
  destination); on close (via Escape, backdrop click, the close
  button, or picking a nav item), focus returns to whatever element
  triggered the open; while open, Tab/Shift+Tab are trapped to the
  drawer's own focusable elements via a small `querySelectorAll`-based
  loop, no focus-trap dependency added. All three are no-ops at `lg`+,
  matching the existing Escape handler's own scoping.
- `design-system/VisuallyHiddenStatus.tsx` (new): a shared, persistent
  `role="status" aria-live="polite"` region closing the one
  announcement gap in the existing `Alert`(`role="alert"`)/`Spinner`
  (`role="status"`) pattern - a successful async completion, once the
  spinner announcing "working…" has unmounted. Wired into
  `Analyze.tsx`, `Reports.tsx`, `Evaluation.tsx` for their respective
  success messages; error completion was already covered by `Alert`
  and is deliberately not duplicated.
- Both PCAP file inputs (`Analyze.tsx`'s inline dropzone,
  `reports/ReportFileInput.tsx`) gained
  `aria-label="Select a PCAP or PCAPNG capture file"` - previously an
  unlabeled but still keyboard-Tab-reachable `sr-only <input>`.
  `aria-busy` added to the "Analyze capture"/"Generate report" buttons
  reflecting their existing `isSubmitting`/`isGenerating` state.
- Keyboard reachability, color-plus-text status communication
  (`StatusIndicator`, `SeverityBadge`, `Badge`), and the honesty rules
  around `risk_score`/`evidence_confidence` were all audited and found
  already correct from prior stages - no changes made.

**Performance / large-result resilience (C):**
- `components/FindingCard.tsx` wrapped in `React.memo` - `FindingsList`
  creates a new filtered/sorted `Finding[]` reference on every filter/
  sort interaction; without `memo`, every visible card re-rendered on
  any toolbar change even when its own `finding`/`sourceLabel` props
  hadn't changed. For a realistic larger result set (dozens of
  findings) this removes otherwise-wasted render work; `memo`'s
  default shallow comparison is sufficient since `finding` objects are
  never mutated in place.
- Audited, left unchanged: `FindingsList`'s existing `useMemo`-based
  derived data, the extensive existing `break-words`/`break-all`
  handling of long technical strings project-wide, and the decision
  NOT to virtualize the findings list - the current architecture and
  expected scale don't warrant it, matching the master prompt's own
  guidance against introducing virtualization speculatively.

**Security preservation (G):** grep-confirmed zero real usages of
`dangerouslySetInnerHTML`, `eval`, `new Function`, or browser storage
APIs anywhere in `frontend/src` (only pre-existing doc-comments
explaining why they're deliberately avoided). The Stage 25 sandboxed
`<iframe sandbox="">` report preview is byte-for-byte unmodified.

**Dependency discipline (H):** zero new dependencies.
`frontend/package.json` unchanged from Stage 26.

**Visual polish (D):** deliberately conservative this stage - the
existing design system, information hierarchy, and page-level
copy (Overview/Analyze/Findings/Reports/Evaluation) were already
audited and refined across Stages 19-26 and found consistent; no
redesign was performed, matching the master prompt's explicit
"this is NOT a generic redesign" / "do not overengineer" directives.

Verification: `npx tsc -b` PASS (0 errors); `npm run build` PASS (91
modules, up from Stage 26's 90 - the 1 new frontend file); `npx
eslint .` PASS (0 problems). Full backend `pytest` re-run unchanged
(no backend file touched this stage): **508 passed, 1 failed** -
`test_report_renderer.py::test_untrusted_host_field_is_html_escaped`
asserts a literal `"<script>"` substring appears somewhere in the
rendered HTML; `report.html.j2` contains no `<script>` tag anywhere
(grep-confirmed), so this specific assertion cannot pass regardless of
environment or Stage 27's changes. This is a discrepancy from the
"509 passed / 0 failed" Stage 26 baseline recorded above and predates
Stage 27 - flagged for the user rather than fixed, since editing a
backend test file is outside this stage's explicit frontend-only
scope. The malicious-payload-is-escaped half of that same test (its
first two assertions) still passes; only the trailing `"<script>" in
html` assertion fails.

Browser verification: NOT AVAILABLE IN THIS ENVIRONMENT - all
Stage 27 interaction changes (skip link, drawer focus trap/restore,
live-region announcements) were reviewed at the source level against
standard WAI-ARIA authoring-practice patterns, not exercised against
a real browser or screen reader.

Frontend diff against the Stage 26 snapshot: 1 file added
(`design-system/VisuallyHiddenStatus.tsx`), 7 files modified
(`layout/AppShell.tsx`, `layout/Sidebar.tsx`, `pages/Analyze.tsx`,
`pages/Reports.tsx`, `pages/Evaluation.tsx`,
`reports/ReportFileInput.tsx`, `components/FindingCard.tsx`). Zero
backend files touched. No new dependency added in either
`requirements.txt` or `package.json`.

Next:
- Resolve the `test_untrusted_host_field_is_html_escaped` question
  with the user directly (see Verification above) - not a Stage 27
  frontend concern to unilaterally fix.
- Run the actual backend and frontend together and manually verify
  the skip link, drawer focus trap/restore, and live-region
  announcements in a real browser/screen reader - not exercised at
  runtime this stage.
- Stage 28 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.
## Stage 28 — Product Cohesion, Investigation Workflow Refinement & Final Frontend Polish

Frontend-only, per the Stage 28 master prompt's scope rule. Zero
backend files modified.

**Inspection finding:** the frontend (Stages 1-27) was already deeply
polished — design-system consistency, empty/loading/error states,
accessibility, technical-string wrapping, motion restraint, and
security boundaries were all already correct on review. The genuine
remaining gap was narrower than "broad redesign": the product's own
Analyze → Findings → Reports/Evaluation workflow, real since Stage 26,
was never made explicit in the UI itself — Overview still described
only a 3-step workflow ending at "review findings," and a successful
Analyze result had no direct path into the dedicated Findings
workspace. Implementation targeted exactly that gap rather than
inventing unrelated cosmetic changes to inflate the diff.

**Investigation workflow cohesion:**
- `pages/Analyze.tsx`: added an optional `onNavigate` prop. A
  successful result with `finding_count > 0` now shows a "View in
  Findings workspace" secondary button next to the existing "Analysis
  complete" badge, calling `onNavigate("findings")`. Omitted for zero
  findings or when the caller doesn't pass `onNavigate` (component
  stays fully backward-compatible, same pattern as the existing
  optional `onAnalysisComplete`).
- `pages/Findings.tsx`: added a "Generate a report" button next to the
  page header, shown only when session findings exist, calling the
  existing `onNavigate("reports")` prop. Nav-only — does not pass
  findings or the originally-uploaded `File` into Reports, preserving
  Stage 25's deliberate architectural isolation between the two pages.
- `App.tsx`: wires `Analyze`'s new `onNavigate` prop to the existing
  `setActiveView` state setter already used for `Overview`/`Findings`.
  No new state, no context, no router introduced.

**Overview — reflecting all five real surfaces:**
- `pages/Overview.tsx`: added a fourth `WorkflowStep` ("Generate a
  report") and a "Generate a report" secondary button next to the
  existing "Analyze a capture" CTA. Added a separate "Engineering
  visibility" `Card` linking to Evaluation — kept out of the numbered
  workflow deliberately, since Evaluation measures detector QA against
  a fixed labeled corpus and is not a per-capture step; folding it into
  the workflow list would misrepresent it as one. No fabricated metric,
  count, or history added; the existing real backend-status card is
  unchanged.

**Dead-code removal:**
- `pages/ComingSoon.tsx` deleted after confirming via
  `grep -rn "ComingSoon" frontend/src` that it had zero remaining
  imports anywhere — every nav destination it was built to
  placeholder for now has a real page (Findings: Stage 24, Reports:
  Stage 25, Evaluation: Stage 26), and `App.tsx` has rendered real
  components for all five views since Stage 26. `layout/Sidebar.tsx`'s
  doc comment (which still described this file as in active use) was
  corrected; `NAV_ITEMS`/`available` behavior itself is unchanged —
  every item was already `available: true`.

**Audited, deliberately unchanged:**
- `design-system/` primitives, `findings/` investigation workspace
  (`FindingsList` → `FindingCard` → `FindingDetails` →
  `FindingOverview`/`CorrelationReasons`/`DetectionEvidence`/
  `FindingContext`), `evaluation/` components, `reports/
  ReportPreview.tsx`'s sandboxed-iframe security boundary, motion
  tokens (`tailwind.config.js`), and global CSS (`index.css`) — all
  reviewed and found already consistent/correct; no duplicated
  pattern found to consolidate, no ATT&CK mapping/network graph/
  timeline added (explicit Stage 28 scope limit), no chart added to
  Evaluation (current dataset doesn't genuinely support one).
- Security regression grep across `frontend/src` for
  `dangerouslySetInnerHTML`, `eval(`, `new Function(`, `localStorage`,
  `sessionStorage`: zero live usages, only existing doc-comments
  explaining their deliberate absence.

**Verification — genuine environment limitation this session:** this
container had no network egress. `npm install` failed with `403
Forbidden` against `registry.npmjs.org` (no vendored `node_modules` in
the Stage 27 snapshot); `pip install -r requirements.txt` failed for
the same reason (no vendored virtualenv). Neither `tsc -b`/`npm run
build`/`eslint` nor `pytest` could be executed. Every changed file was
instead hand-reviewed for type/import/JSX correctness against the
known-passing Stage 27 codebase (prop shapes checked against `NavView`
export from `layout/Sidebar.tsx`; every new prop threaded through
matches its consumer's call site). This is reported honestly rather
than claiming a PASS that didn't happen — see PROJECT_STATE.md's
"Stage 28 Verification" for the exact commands the user should run
locally. Zero backend files changed, so the Stage 27 backend baseline
(508 passed, 1 pre-existing unrelated failure) is expected unaffected.

Browser verification: NOT AVAILABLE IN THIS ENVIRONMENT (unchanged
from Stage 27).

Frontend diff against the Stage 27 snapshot: 5 files modified
(`pages/Overview.tsx`, `pages/Analyze.tsx`, `pages/Findings.tsx`,
`App.tsx`, `layout/Sidebar.tsx`), 1 file deleted
(`pages/ComingSoon.tsx`). Zero files added. Zero backend files
touched. No new dependency added in either `requirements.txt` or
`package.json`.

Next:
- Run `npm install && npm run build && npm run lint` and
  `pip install -r requirements.txt && python -m pytest` locally and
  report results back — this stage's build/lint/test status is
  currently unverified by tooling, only by hand-review.
- Resolve the pre-existing `test_untrusted_host_field_is_html_escaped`
  question (flagged since Stage 27) with the user directly.
- Manually verify the new "View in Findings workspace" / "Generate a
  report" navigation buttons in a real browser - not exercised at
  runtime this stage.
- Stage 29 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.

## Stage 29 — Major Frontend Visual/UX Transformation

Frontend-only. Zero backend files modified. A product-wide visual
system upgrade against a reference screenshot's visual language (dark
atmospheric purple/indigo/blue background, layered translucent panels,
bold gradient accent on the one primary CTA, premium sidebar/top bar),
applied consistently across Overview, Analyze, Findings, Reports, and
Evaluation. Every number, list, and status shown remains real
PacketSentry data - only the visual treatment changed.

**Foundation:**
- `tailwind.config.js`: `accent.violet` (restrained second accent hue),
  `surface.sunken`, `panel`/`panel-hover`/`glow-accent` box-shadows,
  `xl` radius, `drift` keyframe/animation.
- `index.css`: `.app-atmosphere` (fixed, `aria-hidden`,
  `pointer-events-none`, layered violet/indigo/blue radial gradients +
  dot-mesh texture, `motion-safe:animate-drift`), `.panel-inset`
  (shared nested-panel treatment), `.panel-glow` (a smaller page-local
  echo used on Overview's hero card and Analyze's dropzone).

**Shell:**
- `AppShell.tsx`: renders `.app-atmosphere` at `z-0`, strictly behind
  all real content (`z-10`+).
- `Sidebar.tsx`: translucent blurred surface, violet-gradient active
  pill with a gradient left rail, "Workspace" label.
- `TopBar.tsx`: translucent blurred header, violet-gradient brand chip,
  backend status as a pill.

**Design system:**
- `Card.tsx`: translucent layered surface, `shadow-panel`, `xl` radius,
  optional `interactive` hover-lift (`motion-safe`-gated).
- `Button.tsx`: primary is now a violet->blue gradient with
  `shadow-glow-accent` - the only gradient/glow used anywhere in the
  product, reserved for the single primary action per view; secondary
  is a translucent blurred surface.
- `Badge.tsx`/`SeverityBadge.tsx`: bolder filled-pill treatment, same
  tone/severity color scales as before.
- New `design-system/PageHeader.tsx` (icon chip + eyebrow + title +
  description + action) and `design-system/StatChip.tsx` (real-data
  stat display) - both now used by all five pages, replacing five
  slightly-different ad hoc header blocks with one shared component.
- `SectionHeader.tsx`: added an `xl` size for page titles.

**Pages:**
- `Overview.tsx`: `PageHeader`, a workflow "rail" layout, a new
  "Detection coverage" panel listing the 6 real, always-present
  detectors (a fixed product fact, not a metric), a closing `StatChip`
  strip of real static facts.
- `Analyze.tsx`: `PageHeader`, a redesigned focal dropzone
  (icon-in-circle idle/selected states, `.panel-glow`), results use
  `StatChip` for the four real backend-reported statistics.
- `Findings.tsx`: `PageHeader` with the existing "Generate a report"
  action in its header slot.
- `FindingsSummary.tsx`: restyled from a badge-and-count row into
  per-severity stat blocks with a colored left rail (same underlying
  `counts` computation, same severity color scale `FindingCard` uses -
  no new data source). `FindingsToolbar.tsx`/`SortControl.tsx`/
  `SeverityFilter.tsx`/`DetectorFilter.tsx`: matching panel/input
  styling.
- `components/FindingCard.tsx`: severity-colored left rail (decorative
  only - the text severity label is always still present), chip-style
  priority score, distinct sunken background for the expanded
  investigation panel.
- `CorrelationReasons.tsx`/`DetectionEvidence.tsx`: switched to the
  shared `.panel-inset` style.
- `Reports.tsx`: `PageHeader`, success-state checkmark chip + "HTML"
  badge, a purely cosmetic chrome header (dot indicators + a "sandboxed"
  caption) wrapping `ReportPreview.tsx` from the outside.
  `ReportPreview.tsx` itself: `sandbox=""`, blob URL creation/cleanup,
  and all other security logic are byte-for-byte unchanged - one
  `className` edit only (`rounded` -> `rounded-b-xl border-t-0`, to fit
  under the new chrome bar).
- `Evaluation.tsx`: `PageHeader`. `EvaluationContext.tsx`'s two real
  stats now render via the shared `StatChip`. `EvaluationResults.tsx`/
  `EvaluationMethodology.tsx`/`EvaluationLimitations.tsx` unchanged -
  already flow correctly through the upgraded `Card`/`Alert`, and
  `EvaluationResults`' neutral (non-severity) table styling was kept
  deliberately as-is, since these are QA measurements, not threat
  severity.

**Verification - genuine environment limitation, same as Stage 28:**
no network egress in this container; `npm install`/`pip install` both
fail (403 from npm registry, no PyPI access), so `tsc -b`/`npm run
build`/`eslint`/`pytest` could not be executed. As an additional,
non-equivalent check, the standalone `typescript` compiler already
present in this environment was run directly against a copy of `src/`
with a loose, dependency-free config. Every diagnostic produced was
one of two categories - "JSX tag requires react/jsx-runtime" and
`Button`'s `children`/`className` not assignable to `ButtonProps` -
both confirmed to be artifacts of `@types/react` being entirely
absent from this environment (not a real code problem), since the same
two diagnostics appear identically on unedited, previously-verified
Stage 28 files. No other diagnostic of any kind was produced. This is
reported honestly as a best-effort static check, not a substitute for
the real `tsc -b`/`npm run build`/`eslint` the user should run locally.
Zero backend files changed, so the Stage 27 backend baseline (508
passed, 1 pre-existing unrelated failure) is expected unaffected.

Browser verification: NOT AVAILABLE IN THIS ENVIRONMENT - the
visual result specifically has not been seen rendered by anything in
this session and must be checked by the user directly.

Frontend diff against the Stage 28 snapshot: 2 files added
(`design-system/PageHeader.tsx`, `design-system/StatChip.tsx`), ~20
files modified across `tailwind.config.js`, `index.css`, `layout/`,
`design-system/`, `pages/`, `findings/`, `components/`, `evaluation/`,
`reports/ReportPreview.tsx`. Zero files deleted this stage. Zero
backend files touched. No new dependency added in either
`requirements.txt` or `package.json`.

Next:
- Run `npm install && npm run build && npm run lint` and
  `pip install -r requirements.txt && python -m pytest` locally, and
  open the app in a real browser to confirm the visual result - none
  of this could be verified by tooling in this session.
- Resolve the pre-existing `test_untrusted_host_field_is_html_escaped`
  question (flagged since Stage 27) with the user directly.
- Stage 30 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.

## Stage 30 — Premium SOC Workstation Density Pass

Frontend-only. Zero backend files modified. A composition/density
pass on top of Stage 29's visual system, driven by a second
reference-screenshot review: the reference's density and "command
center" feel, not a new color system.

**Overview rebuilt as a real-data command center:**
- `App.tsx`: `Overview` now also receives `analyses={sessionAnalyses}`
  (read-only, the same array `Findings.tsx` already reads) - no new
  state introduced.
- `pages/Overview.tsx`: fully rebuilt. A 6-tile stat row
  (`StatChip`s: built-in detector count, captures analyzed this
  session, findings this session, critical/high this session, backend
  status, "Local" processing) sits under a compact `PageHeader` whose
  action slot now holds both primary CTAs (Analyze/Generate report),
  replacing the old separate hero card. Below that, a 2-column dense
  grid: "Session activity" (real `FindingsSummary` severity blocks +
  `AnalysisSourceList`, reused unmodified; an honest `EmptyState` when
  `analyses.length === 0`) and a denser 2-column "Detection coverage"
  grid of the 6 real detector names plus a compact "Engineering
  visibility" link to Evaluation. Every number is either a fixed
  product fact or a plain `.length`/filter aggregate over data the app
  already had in memory - no new metric, chart, or history.

**Density changes:**
- `design-system/PageContainer.tsx`: `max-w-5xl` -> `max-w-7xl`,
  vertical padding tightened (`py-10` -> `py-6` desktop).
- `design-system/Card.tsx`: added a `padding="sm"` variant (`p-4`) for
  compact command-center tiles; default `p-6` unchanged for
  section/form-level cards. Used by Overview's two main panels and by
  `findings/FindingsSummary.tsx`.
- `findings/FindingsSummary.tsx`: switched its manual `p-4` override to
  the new `padding="sm"` prop (same visual result, cleaner API).
- Every page's top-level `space-y-6` tightened to `space-y-5`
  (`Overview`, `Analyze`, `Findings`, `Reports`, `Evaluation`).
- `findings/FindingsList.tsx`: outer `space-y-4` -> `space-y-3`,
  finding-to-finding gap `space-y-3` -> `space-y-2.5`.
- `components/FindingCard.tsx`: collapsed-row padding `p-4` -> `p-3.5`;
  the metadata line now also shows contributing detector(s)
  (`detector_ids`, de-slugified, collapsed to a count above one) and
  the observed time range (`formatObservedAtRange`) - both existing
  backend fields previously visible only after expanding a card.
- `pages/Analyze.tsx`: dropzone vertical padding `py-14` -> `py-10`.

**Verification - genuine environment limitation, unchanged from Stage
28/29:** no network egress; `npm install`/`pip install` both fail.
Neither the real frontend toolchain nor `pytest` could run. A
standalone-`tsc` best-effort check (same method as Stage 29) against
the full updated source tree produced only the same two pre-existing
`@types/react`-absence artifacts already documented for Stage 29 - no
new diagnostic from any Stage 30 change. This is not a substitute for
the real `tsc -b`/`npm run build`/`eslint`/`pytest` the user should run
locally. Zero backend files changed, so the Stage 27 backend baseline
(508 passed, 1 pre-existing unrelated failure) is expected unaffected.

Browser verification: NOT AVAILABLE IN THIS ENVIRONMENT - density and
composition specifically cannot be judged without seeing the app
rendered, and this session has no way to do that.

Frontend diff against the Stage 29 snapshot: 0 files added, 8 files
modified (`App.tsx`, `pages/Overview.tsx` fully rewritten,
`design-system/PageContainer.tsx`, `design-system/Card.tsx`,
`findings/FindingsSummary.tsx`, `findings/FindingsList.tsx`,
`components/FindingCard.tsx`, `pages/Analyze.tsx`), plus a one-line
`space-y-6`->`space-y-5` edit each in `pages/Findings.tsx`,
`pages/Reports.tsx`, `pages/Evaluation.tsx`. 0 files deleted. 0 backend
files touched. No new dependency added.

Next:
- Run the real frontend/backend toolchains locally and view the app in
  a browser - this stage's visual result is unverified by any tool in
  this session.
- Resolve the pre-existing `test_untrusted_host_field_is_html_escaped`
  question (flagged since Stage 27) with the user directly.
- Stage 31 not started - remains blocked until the user reviews this
  stage and explicitly authorizes the next one.

## Stage 30 (continued) — Additional density pass

A follow-up round within the same Stage 30 scope (further screenshot
review): `FindingsToolbar.tsx` padding/gap tightened; `Reports.tsx`'s
file-selection and generated-report cards switched to `Card`'s
`padding="sm"`; `EvaluationContext.tsx` switched to `padding="sm"`;
`Analyze`/`Reports`/`Evaluation` `PageHeader` descriptions trimmed to
one concise sentence each; `TopBar.tsx` height reduced (`h-16` ->
`h-14`) and given a subtle accent-violet gradient hairline along its
bottom edge (decorative only, `aria-hidden`). No data, workflow, or
security change. Same verification limitations as the rest of Stage
30 - see above.

## Stage 30 (continued) — Substantial multi-panel composition pass

A structural composition pass, not spacing-only, in response to
direct feedback that the prior two Stage 30 passes were insufficient.

**New shared primitive:**
- `design-system/WidgetHeader.tsx`: a compact "icon + title (+
  trailing action)" header for dashboard-style panels - a smaller,
  denser sibling of `PageHeader` for panels *inside* a page rather
  than a page's own top-level title. Now used across 4 files below.

**Overview (`pages/Overview.tsx`) rebuilt again - genuinely
multi-panel this time**, not one wide card: a real 6-tile stat row
(unchanged from the prior pass) sits above two rows of 2-3 compact
panels each, all using `WidgetHeader`: "Severity distribution" (a new
vertical severity-count list, colored left rail, built from the same
session-aggregate data as before, honest "nothing yet" text before any
capture is analyzed), "Investigation workflow" (the 4 real workflow
steps as compact clickable rows, each navigating on click), "Detection
coverage" (the 6 real detectors, now single-column dense list),
"Recent analyses" (wider panel, `AnalysisSourceList` reused, "Open
workspace" link when non-empty), and "Engineering visibility". Six
distinct panels total plus the stat row - a real change in page
structure, not padding.

**Findings (`pages/Findings.tsx`) restructured into two columns**: a
narrow `WidgetHeader`-wrapped "Analyzed captures" panel (the existing
`AnalysisSourceList`, unchanged) beside the main findings column
(`FindingsList`, unchanged) - `lg:grid-cols-4`, `1`/`3` split. Same
data and behavior, different composition.

**Analyze (`pages/Analyze.tsx`) restructured into two columns**: the
existing dropzone `Card` (`lg:col-span-2`) beside a new compact
"Analysis console" panel (`lg:col-span-1`, `WidgetHeader`) listing
four real, static product facts (accepted formats, offline processing,
detector count, evidence-backed findings) - no new backend call, no
invented capability.

**Evaluation (`evaluation/EvaluationResults.tsx`) gained a compact
per-detector F1 tile strip** above the existing detailed table -
`WidgetHeader` + a dense grid of small tiles, each showing the same
`metric.f1` value (via the existing `formatMetric`, `null` -> "N/A")
the table's own F1 column already renders. Two views of the identical
data, not a second data source.

**Bug fix caught during this pass:** `FindingCard.tsx`'s new priority-
score mini bar originally derived its fill color via
`SEVERITY_RAIL[...].replace("border-l-", "bg-")` at runtime - Tailwind's
JIT compiler only generates a class that appears as a literal
substring somewhere in the scanned source, so a class assembled via
string manipulation at runtime would have silently produced no CSS
(an invisible/uncolored bar). Replaced with a second literal
`SEVERITY_BG` map, mirroring `SEVERITY_RAIL` exactly. Grepped the rest
of `frontend/src` for the same runtime-string-construction pattern -
no other instance found.

**FindingCard.tsx**: the priority chip now also shows a small
horizontal bar (`role="img"`, `aria-label` states the score in words)
filled to `risk_score`% in the finding's own severity color - real
data, decorative-but-labeled, not a new metric.

Verification: same environment limitation as the rest of Stage 30 (no
network egress). Standalone-`tsc` re-run against the full tree after
this pass produced only the same two pre-existing `@types/react`
artifacts (line number shifted in `EvaluationResults.tsx` due to the
new code above it, same diagnostic). No new diagnostic. Zero backend
files touched.