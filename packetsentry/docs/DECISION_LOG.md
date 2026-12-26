# PacketSentry — Decision Log

## ADR-001
Decision: Use Scapy instead of PyShark for packet parsing.
Reason: PyShark shells out to `tshark`, requiring a Wireshark
install/PATH setup on Windows. Scapy installs cleanly via pip.
Status: Accepted.

## ADR-002
Decision: FastAPI for the backend API.
Reason: Async-capable, automatic OpenAPI docs, Pydantic schemas double
as data-contract documentation — useful for an MSc-application-quality
portfolio artifact.
Status: Accepted.

## ADR-003
Decision: React + TypeScript + Vite for the frontend.
Reason: Matches existing project stack (Vocabulary app); fast dev
loop; Tailwind suits the restrained professional aesthetic requirement
better than a heavy component-kit approach.
Status: Accepted.

## ADR-004
Decision: SQLite as the only database.
Reason: Zero-infrastructure, file-based, sufficient for a
single-analyst local tool. No Postgres/Redis/etc. without a genuine
future requirement.
Status: Accepted.

## ADR-005
Decision: All PCAP processing is local-only; no external API calls
with packet data by default.
Reason: Privacy/safety — PacketSentry must not exfiltrate potentially
sensitive capture contents.
Status: Accepted.

## ADR-006
Decision: Findings are evidence-first — every finding must state what
happened, where, when, why it's suspicious, supporting evidence,
confidence, and recommended next step. No bare "suspicious activity
detected."
Status: Accepted.

## ADR-007
Decision: MITRE ATT&CK mapping is optional per finding, evidence-first,
and never forces a sub-technique the evidence doesn't support.
Status: Accepted.

## ADR-008
Decision: "Attack Progression" is an explicit PacketSentry-native
concept, clearly distinguished from MITRE ATT&CK itself, with a
`NOT_OBSERVABLE_FROM_PCAP` status for tactics a passive capture cannot
evidence (execution, persistence, privilege escalation, etc.).
Status: Accepted.

## ADR-009
Decision: Repository-based context management (`docs/PROJECT_STATE.md`,
`CONTEXT_HANDOFF.md`, etc.) to keep multi-session development
context-efficient.
Status: Accepted.

## ADR-010
Decision: Internal naming uses `attack` (not `attck`); the UI always
displays the official name "MITRE ATT&CK".
Reason: Correction requested at Stage 1; `attck` was an unintentional
abbreviation in the Stage 0 revision doc.
Status: Accepted.

## ADR-011
Decision: The `corrupted_capture_path` test fixture truncates a valid
PCAP inside the *declared packet data* of a complete record header,
not inside the 16-byte record header itself.
Reason: Real-package local verification (`pytest` against actual
`scapy`) showed Scapy's `PcapReader` treats a truncated *trailing
record header* as a normal end-of-capture (no exception, 0 packets
read) - not a corruption. Truncating instead inside a fully-declared
record's payload (header intact, `incl_len` says more bytes than are
actually present) reliably raises inside Scapy while reading packet
data, which is the behavior `CORRUPTED_CAPTURE` is meant to catch.
This preserves the EMPTY_CAPTURE vs CORRUPTED_CAPTURE distinction
correctly rather than weakening either test.
Status: **Superseded by ADR-012** — a second local pytest run showed
this fixture-only fix was insufficient: the installed Scapy version
did not raise for the payload-truncation case either. Kept here for
history; do not rely on Scapy's exception behavior for corruption
detection (see ADR-012).

## ADR-012
Decision: PacketSentry performs its own deterministic structural
capture validation (`app/ingestion/structural_validator.py`) rather
than relying on Scapy's `PcapReader` to raise on truncated/corrupted
captures.
Reason: Two consecutive local-pytest findings (against the real,
installed scapy package) showed Scapy's `PcapReader` is not a
reliable corruption signal - it silently tolerated both a truncated
trailing record header AND a record declaring more payload than was
present, in both cases returning cleanly instead of raising. A
capture format's on-disk structure (pcap global header + fixed-size
per-record headers with explicit lengths; pcapng's length-prefixed,
length-suffixed blocks) is fully mechanically verifiable without a
full parse, so PacketSentry now walks that structure itself -
lightweight, streaming-friendly (seeks past payload bytes rather than
reading them) - before ever handing the file to `PcapReader`. This
makes CORRUPTED_CAPTURE vs EMPTY_CAPTURE a property PacketSentry
controls directly rather than an accident of the installed parser
library's leniency. `PcapReader` remains the mechanism used to
actually read packet content once a file is confirmed structurally
sound; `rdpcap()` is still never used.
Status: Accepted.

## ADR-013
Decision: TCP and IPv4 flag extraction in normalization uses explicit
protocol-standard bitwise integer masking (`int(flags_field) & 0x02`
etc.) instead of Scapy's `'S' in pkt.flags` FlagValue-membership idiom.
Reason: The user's local pytest run (48 passed, 7 failed) showed valid,
ordinary packets (e.g. `Ether()/IP(...)/TCP(flags="S")`) were producing
`NormalizationResult.packet == None` - traced to the `in`-based flag
check raising an exception for some packets that was then caught by
`normalize_packet`'s exception handler and silently turned into a
warning. Standard TCP/IPv4 flag bit values (RFC 793, RFC 3168, RFC 791)
are unambiguous and version-independent; computing them via `int()`
coercion plus bitwise AND removes the dependency on Scapy's internal
flag-wrapper behavior entirely. All other extracted numeric/string
fields were also hardened with explicit `int()`/`str()` coercion for
the same defensive reason.
Status: Accepted.

## ADR-014
Decision: Flow identity is `(ip_version, transport_protocol,
endpoint_low, endpoint_high)` with endpoints canonically sorted by
`(ip, port)` (port treated as `-1` when absent, for ICMP); actual
observed direction is tracked separately via `forward_endpoint`/
`reverse_endpoint`, set from whichever endpoint sent the first packet
seen for that flow. ARP is excluded from flow reconstruction entirely
(no IP layer - not a flow). ICMP gets a reduced flow representation
with `port=None` on both endpoints rather than being forced into a
TCP/UDP-style port-based model. TCP session/state-machine splitting
(new logical flow after FIN+new SYN on the same 5-tuple) is
explicitly out of scope for Stage 4 - every packet sharing a flow's
identity for the life of the capture belongs to one Flow object.
Reason: This is the simplest model that satisfies bidirectional
aggregation correctly without inventing complexity (session tracking,
timeouts) the current stage doesn't need; it can be layered on later
if a specific detector genuinely requires it.
Status: Accepted.

## ADR-015
Decision: `Flow` gained a `packet_timestamps: list[float]` field
(parallel array to the existing `packet_indices`), populated by
`flow_reconstructor.py` alongside indices.
Reason: Stage 5's inter-arrival-time statistics (mean/min/max/stddev/
median - needed later for beaconing-style detectors) require each
packet's timestamp, which Stage 4 didn't retain (only aggregate
start/end time and packet indices). This is the smallest possible
extension: floats only, never raw packets, fully additive (existing
Flow consumers/tests are unaffected since it's a new defaulted field,
not a change to any existing one).
Status: Accepted.

## ADR-016
Decision: `extract_window_features()` only emits windows that contain
at least one flow (sparse output), anchored to the minimum flow
start_time in the input.
Reason: A long, sparsely-active capture with a small window size
could otherwise require materializing many empty window entries
(e.g. a 2-hour capture with 60s windows and traffic only in the first
5 minutes would otherwise produce ~115 empty windows) for no
analytical benefit - a detector reasoning about window-level activity
can treat "window absent" and "window present with zero flows"
identically. Window boundaries remain fully deterministic for a given
input regardless of flow ordering, satisfying the reproducibility
requirement without the sparse-vs-dense tradeoff working against it.
Status: Accepted.

## ADR-017
Decision: `PortScanDetector` (Stage 7) excludes ICMP flows entirely
(filters to TCP/UDP only) and performs its own PER-GROUP time
windowing - grouping flows by `(src_ip, dst_ip)` for vertical scans or
`(src_ip, dst_port)` for horizontal scans, then bucketing each group's
flows into windows anchored to that group's own earliest flow - rather
than calling `app.features.extract_window_features()`.
Reason: ICMP has no port concept, so "unique destination ports" is
meaningless for it (consistent with Stage 4's ADR-014 - ICMP was never
forced into a port-based flow model, and the same principle applies
here). `extract_window_features()` windows the ENTIRE capture globally
across all hosts/ports at once, which would mix unrelated scanning
activity (or non-scanning activity) between different source/
destination pairs into the same window bucket and produce meaningless
aggregate counts; per-group windowing (anchored per-group, not
globally) is what a vertical/horizontal scan actually needs to reason
about "did this specific source contact many ports/hosts within some
window". This is detector-specific application of the generic
FlowFeatures rows, not a new hidden feature-extraction system - no
Stage 5 code was touched.

## ADR-018
Decision: Stage 8 (DNS Tunneling) adds DNS message extraction to
normalization (`DnsInfo`/`DnsQuestion` on `Packet`, UDP port 53 only -
no DNS-over-TCP), a small generic `Flow.dns_query_names` /
`FlowFeatures.dns_query_names`/`dns_query_count` field pair (forward-
direction query names only, never response data), and a new generic
`app/features/text_features.py` module (`shannon_entropy`,
`unique_character_ratio`, `digit_ratio`) that the detector uses but
that lives in the feature layer, not inside the detector.
`DnsTunnelingDetector` itself follows ADR-017's per-group windowing
pattern (grouping by `(src_ip, naive_parent_domain)` instead of
`(src_ip, dst_ip)`/`(src_ip, dst_port)`), and requires at least 3 of 4
independent signals (long query / high entropy / high volume / high
uniqueness) before emitting a detection, plus a small non-configurable
floor on minimum evaluable query count per group+window.
Reason: DNS query names did not exist anywhere in the pipeline before
Stage 8 - Stage 5's `FeatureSet` genuinely lacked the data needed, so
a feature-layer extension was required (per the Stage 8 execution
brief's "verify from existing FeatureSet first, extend only if
missing" rule), kept as small and generic as reasonably possible
rather than DNS-tunneling-specific. DNS-over-TCP was excluded because
it is length-prefixed and not dissected the same way by Scapy's
automatic layer binding as DNS-over-UDP, and real-world DNS
overwhelmingly runs over UDP; this is a documented limitation, not
silently mishandled. Requiring multiple simultaneous signals (rather
than any single metric) is the direct, explicit anti-false-positive
requirement from the Stage 8 brief - a single long or high-entropy
query is common in legitimate traffic (CDNs, cloud resource names,
tracking identifiers) and must not alone imply tunneling. The minimum-
evaluable-query-count floor exists because the "high uniqueness"
signal is trivially satisfied at very small sample sizes (a group of
1-2 distinct queries always has a uniqueness ratio of 1.0), which
could otherwise let a single unusual query reach the required signal
count together with the uniqueness signal on essentially no evidence -
this floor is deliberately NOT exposed as a configurable threshold
(unlike the four real signal thresholds), to keep the configuration
surface minimal.

## ADR-019
Decision: Stage 9 (Beaconing) adds a new generic module
`app/features/timing_stats.py` (`coefficient_of_variation`,
`compute_interval_statistics`) and `BeaconingDetector`. Unlike Port
Scan (ADR-017) and DNS Tunneling (ADR-018), which both bucket each
group into fixed-width time windows, `BeaconingDetector` evaluates
each `(src_ip, dst_ip, dst_port, transport_protocol)` group's FULL
interval sequence in one pass - no windowing. Grouping uses each
flow's own `start_time` as one connection/communication event
(analogous to DNS Tunneling's per-flow query events); no changes were
made to `Flow`/`FlowFeatures` - the existing `start_time`, `src_ip`,
`dst_ip`, `dst_port`, `transport_protocol`, and `total_packet_count`
fields were sufficient. Detection requires two hard gates
(`minimum_observations`, default 6; `minimum_duration_seconds`,
default 180s) before evaluating three independent signals
(`low_interval_variance` via interval coefficient of variation,
`bounded_jitter` via min/max interval vs. median with a configurable
tolerance ratio, `consistent_traffic_shape` via packet-count
coefficient of variation across the group's flows), requiring at
least 2 of 3 by default. ICMP is excluded entirely (no `dst_port` to
group on).
Reason: beaconing is fundamentally about SUSTAINED regularity across
an entire observed relationship - chopping a continuous sequence into
arbitrary fixed windows (the ADR-017/018 pattern) would fragment the
very interval sequence being measured, potentially hiding real
regularity that spans a window boundary or fabricating apparent
regularity within a short window that isn't representative of the
whole. Requiring an explicit minimum observation count AND a minimum
observed duration directly enforces "sustained," rather than inferring
it indirectly from a window count as the other two detectors do -
this is the stage's most significant departure from their pattern,
and is intentional, not an oversight. The generic `timing_stats.py`
module exists because `FlowFeatures.inter_arrival_*` (Stage 5) already
computes the same kind of statistics but only WITHIN one flow (between
packets of that flow) - beaconing needs the same math BETWEEN separate
flows (between connection start times), which is a different level of
aggregation Stage 5 does not and should not provide (it would require
Stage 5 to know about cross-flow grouping, which is out of its scope).
The module is deliberately generic (operates on any timestamp/value
sequence) so future detectors can reuse it without duplicating the
math, per the same reasoning as `text_features.py` in ADR-018. Three
signals rather than four (as Stages 7-8 used) was a deliberate
simplification: unlike DNS Tunneling's four largely-independent
signals, "low interval variance" and "bounded jitter" are closely
correlated (both derived from the same interval distribution), so a
fourth signal purely for signal-count padding would not add
meaningfully independent evidence; three well-separated signals (two
timing-based, one traffic-shape-based) is honest about what is
actually independently observable. False-positive philosophy: the
detector does NOT attempt to distinguish legitimate periodic services
(NTP, health checks, telemetry) from beaconing via any allowlist,
reputation check, or protocol-specific heuristic - that would require
external threat-intelligence data, explicitly out of scope per the
Stage 9 brief. Instead, false-positive resistance comes from (a) the
two hard gates filtering out short/sparse traffic, and (b) requiring
multiple signals together. A genuinely fixed, sustained, highly
regular single destination (whether a monitoring heartbeat or a beacon)
will still trigger - this is a documented, accepted limitation, not
a bug: PCAP metadata alone cannot make that distinction, and the
detector's explanation says so explicitly every time
("...does not establish malicious intent...").
Status: Accepted.
## ADR-020
Decision: Stage 10 adds three independent detectors -
`BruteForceDetector`, `SuspiciousOutboundDetector`,
`ArpSpoofingDetector` - and one genuine feature-layer extension:
`FeatureSet.arp_observations: list[ArpObservation]`, populated by a
new `app/features/arp_features.py::extract_arp_observations()` that
consumes `Packet` directly (not `Flow`/`FlowFeatures`).
Reason (ARP feature extension): ARP is deliberately never modeled as
a Flow (Stage 4 decision - ARP has no ports and no bidirectional
session, so forcing it into the Flow model would misrepresent it).
`ArpSpoofingDetector` genuinely needs per-packet IP<->MAC mapping
data, which therefore does not and cannot exist anywhere in
`FlowFeatures`. Rather than have the detector read `Packet.arp`
directly (which would violate the "no raw packets in
`app/detection/`" boundary every other detector respects),
`ArpObservation` and its extraction function live in `app/features/`
exactly like every other feature model - just sourced from `Packet`
instead of `Flow`, because that is the only architecturally honest
option for data that Flow reconstruction has always deliberately
excluded. This is additive only: `FeatureSet.flow_features`,
`host_features`, and `window_features` are unchanged, and every
existing detector that never touches `arp_observations` is unaffected
(it defaults to `[]`).
Reason (three-detector grouping/evidence models, kept independent):
the three detectors solve genuinely different problems and were
deliberately NOT forced into one shared heuristic. `BruteForceDetector`
reuses Port Scan/DNS Tunneling's per-group FIXED-WINDOW pattern
(ADR-017/018) because brute force is about a BURST concentrated in a
short window - the opposite framing from Beaconing's whole-sequence
evaluation (ADR-019). `SuspiciousOutboundDetector` is the first
detector to compute CAPTURE-WIDE statistics (destination/port
frequency across every flow, not just within one group) before
evaluating any single group, because rarity is only meaningful
relative to the whole capture's actual traffic distribution - a
per-group-only view could not tell a genuinely rare destination from
an ordinary one. `ArpSpoofingDetector` groups by IP (not by
src/dst/port/protocol like the flow-based detectors) since the
question it answers - "how many distinct MACs claimed this IP" - is
inherently about one identity, not a communication pair. All three
still use the identical Stage 6 `Detector`/`DetectorConfig`/
`RawDetection`/`DetectorRegistry`/`DetectionEngine` contract - no
second detection framework was created.
Reason (evidence stays provider-neutral): every `RawDetection` from
all three detectors contains only facts already present in the
capture (IPs, ports, protocols, counts, timestamps, packet/flow
references) - no field anticipates or hardcodes any specific future
external-intelligence provider (e.g. no `virustotal_score` or
`abuseipdb_verdict`-shaped field exists anywhere). This keeps a future
enrichment layer purely additive - it could annotate existing evidence
without any existing detector needing to change - without Stage 10
having to design or commit to what that layer looks like.
Status: Accepted.

## ADR-021
Decision: post-Stage-10 correction (found via the user's local pytest
run: 334 passed, 17 failed). Two independent root causes, both fixed:

(1) `BruteForceDetector` switched from fixed-grid time-window bucketing
(the ADR-017/018 pattern - buckets anchored to an absolute, group-wide
start time) to GAP-BASED CLUSTERING (`_cluster_by_gap`): flows are
sorted by `start_time` and split into a new cluster whenever the gap
between two consecutive attempts exceeds `observation_window_seconds`
(whose meaning changed accordingly - now "max tolerated gap between
attempts", not a fixed bucket width; the config key name was kept
since the parameter's role in the config surface is unchanged, only
its precise semantics).
Reason: fixed-grid bucketing anchors windows to an absolute time
position, so a single continuous burst that happens to straddle a
bucket boundary gets fragmented - sometimes into multiple buckets that
each independently qualify (3 failing tests expected 1 detection, got
2), sometimes into fragments that individually fall below the
attempt-count threshold even though the burst as a whole clearly would
not (a false negative - one test expected 2 separate bursts to produce
2 detections but one burst's fragments straddled a bucket boundary and
neither fragment alone met the threshold, producing only 1). Gap-based
clustering has neither failure mode: it only cares about the actual
temporal continuity of attempts, never their absolute position. This
is specific to Brute Force's problem shape (a single ongoing burst
must always be ONE detection, regardless of span) and is not a
retroactive claim that Port Scan/DNS Tunneling's fixed-window pattern
is wrong for their own problems - a port scan or DNS tunneling burst
crossing a window boundary and getting counted twice is far less
likely to matter and wasn't observed as a defect for either. One test
(`test_window_override_changes_behavior`) exercised the OLD fixed-
window semantics directly and was rewritten to exercise the NEW
gap-based semantics instead; the other three affected tests needed NO
change at all - they were correct all along, and only failed because
the implementation didn't yet match the behavior they specified.

(2) `SuspiciousOutboundDetector`'s test suite used RFC 5737
documentation-range addresses (203.0.113.0/24 TEST-NET-3, 198.51.100.0/24
TEST-NET-2) as synthetic "external destination" stand-ins.
Python's `ipaddress.IPv4Address.is_private` - the detector's actual
internal/external classification mechanism - correctly treats these as
non-public/reserved, the same as RFC 1918 private ranges, since they
were never meant to represent real routable internet destinations.
This meant the test fixtures' intended "external" destinations were
being classified as "not external" by the (correct) implementation,
causing the internal-source/external-destination eligibility gate to
exclude them, producing 0 detections where the tests expected 1+ (14
failing tests, all in this file).
Reason for the fix direction (test fixtures corrected, NOT the
detector): `is_private` is the standard, well-defined, IANA-registry-
based answer to "is this address meant for private/reserved use rather
than the public internet" - it is the objectively correct rule for a
real product, and real captures essentially never contain RFC 5737
documentation-range traffic in the first place, so this was purely a
test-construction mistake, not a production concern. The test fixtures
were changed to use the 5.101.0.0/16 range instead (confirmed globally
routable, not reserved for any special purpose, arbitrary/synthetic
with no attempt to represent any real service) - the detector's
`_is_private` implementation was not modified at all. One test
(`test_rare_destination_threshold_override_changes_behavior`) needed
an additional fixture correction beyond the address swap: its 3
identical-destination flows coincidentally also hit the default
rare-port threshold exactly, meaning the `rare_port` signal was firing
alongside `rare_destination` and the test's "no detection at baseline"
assumption was wrong for a different, unrelated reason - fixed by
adding internal-to-internal noise flows on the same port (which
inflate the port's capture-wide frequency without themselves being
eligible for detection) to properly isolate the destination-rarity
signal being tested.

Both corrections were independently re-verified with pure-Python
reimplementations of the respective logic against every affected test
scenario before being applied.
Status: Accepted.

## ADR-022
Decision: Stage 11 (Evidence Correlation) adds a new, separate
`app/correlation/` package - `CorrelationConfig`, `CorrelationReason`,
`CorrelatedFinding` (`app/correlation/correlation_model.py`) and
`correlate()` (`app/correlation/correlator.py`) - sitting ABOVE
`app/detection/`, never inside it. `correlate()` takes the
`list[RawDetection]` a caller already obtained from
`DetectionEngine.run().detections` and groups them into
`CorrelatedFinding`s via two deterministic rules only:
(1) `shared_flow_evidence`/`shared_packet_evidence` - any overlap in
`affected_flow_keys` or `evidence_packet_indices` between two
detections always correlates them, unconditionally; (2)
`same_source_temporal_proximity` - two detections sharing the same
`affected_hosts[0]` correlate ONLY IF both have an `observed_at` and
the gap between them is within `CorrelationConfig.temporal_correlation_window_seconds`
(default 300s). Grouping is transitive (connected components via a
minimal in-module union-find - no graph library dependency) so a chain
of pairwise-related detections all land in one finding even if the
endpoints alone wouldn't match a rule. Every input detection appears
in exactly one output finding: either as part of a genuine
multi-detection correlation, or alone in a singleton finding
explicitly marked `is_correlated=False` - a complete partition, never
a lossy filtered subset.
Reason (separate package, not inside `app/detection/` or
`DetectionEngine`): correlation is a genuinely different
responsibility from detection (per the Stage 11 brief's own framing -
"did this pattern occur" vs. "are these observations related") and
consumes `DetectionEngine`'s OUTPUT rather than participating in
detector execution - `DetectionEngine.run()` is unmodified, and no
detector or the Stage 6 framework needed any change. This keeps
correlation independently testable and replaceable without touching
proven Stage 1-10 code, and keeps `RawDetection` itself as the single,
un-duplicated detection contract - `CorrelatedFinding` wraps full
`RawDetection` objects rather than re-deriving a parallel evidence
model.
Reason (same-host-alone excluded as a correlation trigger): a shared
`affected_hosts[0]` with no time bound would merge two behaviorally
unrelated detections from opposite ends of a long capture into one
artificial finding purely because they happened to involve the same
IP at some point - explicitly the "over-correlation" failure mode the
Stage 11 brief warns against. Requiring temporal proximity as well
keeps the rule meaningful ("multiple things happened to this host
around the same time") rather than trivially true for any busy host
in any capture.
Reason (destination-context correlation excluded entirely): the Stage
11 brief itself flags "shared source + overlapping destination
context" as needing careful handling before being genuinely useful,
and the current detector evidence model (`affected_hosts` mixes source
and destination identities inconsistently across detectors - see
ArpSpoofingDetector's `[ip, *macs]` vs. every flow-based detector's
`[src_ip, dst_ip, ...]`) does not yet provide a clean, uniform way to
isolate "destination" from "source" across all six detectors. Adding
this rule now would require either a fragile per-detector special case
or a broader `RawDetection` evidence-shape change - out of scope for
Stage 11, which explicitly must not require rewriting working
detectors. Documented as a candidate for a future stage once/if
`RawDetection` evidence gains an explicit source/destination
distinction.
Reason (`affected_hosts[0]` as the "primary host" convention): every
one of the six existing detectors already places its primary subject
first in `affected_hosts` (the source IP for the five flow-based
detectors, the conflicting IP itself for `ArpSpoofingDetector`) -
verified by inspection of all six detector implementations before
relying on this, not assumed. This meant zero detector code needed to
change to support host-based correlation.
Reason (only one config value exposed): per the Stage 11 brief's own
caution against configuration that "sounds useful" without a concrete
need - `minimum_detections_per_finding` is unnecessary since a
singleton finding is a legitimate, meaningful output (an explicitly
uncorrelated detection), and toggling individual rules on/off was not
implemented since both rules are cheap and, being evaluated
independently per pair, harmless to leave always-on; only the one
threshold that genuinely changes behavior in a meaningful way
(temporal window width) is exposed.
Reason (deterministic finding IDs assigned after final sort): sorting
first by `(observed_at, detector_ids, -member_count)` and only then
assigning sequential `finding-0001`, `finding-0002`, ... IDs guarantees
identical output (including IDs) regardless of the order detections
were originally passed in - verified directly with a determinism test
using reversed input order.
Status: Accepted.

## ADR-023
Decision: Stage 12 (Risk Scoring + Security Finding Construction) adds
a new `app/findings/` package sitting ABOVE `app/correlation/`, never
inside it - `finding_model.py` (`Finding`, `Severity`,
`EvidenceConfidence`, `RiskScoreBreakdown`), `risk_scorer.py` (pure,
independently-testable scoring functions), `finding_builder.py`
(`build_findings()`, the single orchestration entry point). Strict 1:1
mapping from `CorrelatedFinding` to `Finding` - never re-groups,
re-correlates, or re-runs detection. `Finding.finding_id` reuses
`CorrelatedFinding.finding_id` verbatim rather than inventing a second
identity system.
Reason (risk_score is a heuristic prioritization score, never a
probability): stated explicitly in `risk_scorer.py`'s module docstring
and in every generated `Finding.explanation` - PacketSentry has no
statistical or ML basis for a genuine probability estimate, and
presenting one would be dishonest false precision. The score exists
purely to help an analyst triage findings by relative evidence
strength.
Reason (formula and double-counting strategy): `risk_score` is a sum
of five bounded components - `base_evidence_strength` (the MAXIMUM,
never the sum, of the distinct contributing detectors' heuristic
weights - firing the same detector repeatedly, or having several
detectors reference the identical underlying flow, never multiplies
this term), `supporting_evidence_bonus` (a capped bonus per ADDITIONAL
DISTINCT detector_id beyond the first - raw detection count is
irrelevant, only distinct categories of evidence count, and the cap
bounds how much corroboration can add regardless of how many
detectors pile on), `correlation_bonus` (a flat bonus, but ONLY for a
genuine multi-detection correlation the Stage 11 layer already
established - never for a singleton), `scope_bonus` (a capped bonus
per additional distinct host involved), and `sustained_activity_bonus`
(a flat bonus if the finding's observed span meets a minimum
duration). The raw total is rounded and clamped to [0, 100]. Every
component is exposed on the `Finding` itself via `RiskScoreBreakdown`,
so the exact computation is auditable per finding, never a black box.
Reason (per-detector base-strength table owned by `risk_scorer.py`,
not `DetectorMetadata`): a detector's `category` (from
`DetectorMetadata`, unchanged) is descriptive, not a risk weight -
detectors remain explicitly severity/risk-agnostic, and Stage 12 must
not add scoring awareness to any detector. `DETECTOR_METADATA` in
`risk_scorer.py` is therefore a SEPARATE, purpose-specific table this
layer owns, small and explicit (a plain dict, not a duplicate of
`DetectorMetadata`, not derived from a `DetectorRegistry` lookup) -
chosen over threading a live registry through every call because it
keeps the entire findings layer testable with plain synthetic
`RawDetection`/`CorrelatedFinding` objects, with no real detector
instances required anywhere in its test suite.
`suspicious_outbound`'s base strength (20, the lowest of the six) is a
direct, deliberate carry-through of that detector's own explicit
self-description as a weak, low-confidence triage signal (see its
DETECTION_CATALOG.md entry) - scoring must not silently erase a
detector's own stated evidentiary weakness.
Reason (severity boundaries, one canonical mapping): `score_to_severity()`
in `risk_scorer.py` is the ONLY place a score-to-severity threshold is
defined; no detector, and nothing in `app/findings/`, assigns severity
independently. The five-tier split (INFO/LOW/MEDIUM/HIGH/CRITICAL at
0/20/40/60/80) is a plain heuristic division of the 0-100 scale into
intuitive prioritization bands - not empirically validated against
real incident outcomes, stated explicitly in the `Severity` docstring.
Reason (evidence confidence, never a probability): `EvidenceConfidence`
answers "how direct and corroborated is the supporting evidence",
never "how likely is this to be malicious". A singleton finding can
never reach HIGH (at most MEDIUM, and only if its sole detector's own
base strength is itself not low); a correlated finding only reaches
HIGH when correlated via DIRECT evidence overlap (`shared_flow_evidence`/
`shared_packet_evidence`) rather than the weaker, circumstantial
`same_source_temporal_proximity` rule - explicitly guards against the
Stage 12 brief's own warning not to assign HIGH merely because many
detections exist.
Reason (limitations are category-specific, never generic boilerplate):
`CATEGORY_LIMITATIONS` maps each of the six detector categories to its
own specific, already-documented limitation (reusing language already
present in each detector's DETECTION_CATALOG.md entry, not inventing
new claims) - a finding only carries the limitations of the categories
actually present in its evidence, deduplicated, never a single
boilerplate line stamped on every finding regardless of relevance.
Reason (title/explanation generated from real fields only): both are
built exclusively from data already on the `CorrelatedFinding`/
`Finding` (categories present, primary host, risk score, severity,
detector IDs, and the correlation layer's own explanation text, reused
rather than re-derived) - no measurement, count, or claim is invented.
Every `Finding.explanation` ends with an explicit, unconditional
statement that the score is not a probability of compromise, malware,
or attacker success.
Status: Accepted.

## ADR-024
Decision: Stage 13 adds `app/analysis/` - `analysis_model.py`
(`AnalysisStatus`, `IngestionErrorSummary`, `InputMetadata`,
`ProcessingStatistics`, `AnalysisResult`) and `analyzer.py`
(`build_default_registry()`, `analyze()`, and the file-independent
core `_analyze_normalized_results()`) - the single top-level
application boundary: `analyze(path) -> AnalysisResult` runs the
complete existing pipeline (ingestion through risk scoring) and
returns one stable result object. This is pure orchestration/wiring -
no detection, correlation, or scoring logic is implemented, duplicated,
or modified anywhere in this package.
Reason (two-function split - `analyze()` vs.
`_analyze_normalized_results()`): every lower layer in this codebase
is tested against synthetic objects, never real capture files (no
detector, feature, flow, or normalization test constructs an actual
PCAP). Preserving that property for the orchestration layer itself
required separating file I/O/validation (`analyze()`, which needs
Scapy-backed ingestion) from the deterministic core pipeline logic
(`_analyze_normalized_results()`, which accepts an already-obtained
`list[NormalizationResult]` and needs nothing beyond pydantic models
this sandbox already has). This is not speculative abstraction - it
directly enabled writing and reasoning through the full Stage 13 test
suite without a real capture file anywhere.
Reason (materializing the full `list[NormalizationResult]`, unlike
`normalize_capture`'s own streaming design): the orchestrator has TWO
independent consumers of the packet stream - `reconstruct_flows` and
`extract_arp_observations` (ARP is never part of any Flow - ADR-020) -
and a single-pass generator cannot serve two independent consumers
without materializing it first. This is a deliberate, honestly
documented trade-off specific to this orchestration layer needing two
passes; the underlying ingestion/normalization layers remain
streaming-capable end to end and are unchanged. For very large
captures this is a real memory-scaling limitation of this stage,
stated plainly rather than hidden.
Reason (only two `AnalysisStatus` values - SUCCESS / INVALID_INPUT,
no "PARTIAL" state): the existing architecture already has an
established, working error-isolation boundary exactly where it's
needed - `DetectionEngine.run()` already isolates one detector's
exception from the other five and reports it via
`DetectorExecutionError`, a pattern this stage reuses verbatim via
`AnalysisResult.detector_errors` rather than re-inventing. Above that
level, every other stage (correlation, risk scoring) is pure,
exception-free computation over already-validated data with no
realistic per-item failure mode to isolate. Below it, `validate_capture`
already fails fast and completely before any packet streams - there is
no meaningful "partially valid capture" state in the current
architecture to represent. A finding count of zero is therefore always
a legitimate `SUCCESS` (most captures are not attacks), and a capture
that fails ingestion validation is always a complete, fatal
`INVALID_INPUT` - nothing in between currently exists to model.
Reason (`build_default_registry()` exists rather than requiring every
caller to wire up all six detectors by hand): this is exactly the
inline registration pattern every detector's own test file already
uses, extracted once so the orchestrator (and any future caller) has a
single, correct, complete way to get the standard detector set -
still just assembly of existing detector classes, not new detection
logic, and every parameter (`registry`, `detector_configs`,
`correlation_config`, `risk_config`, `window_seconds`) remains fully
overridable so no second configuration system was introduced.
Status: Accepted.

## ADR-025
Decision: Stage 14 adds `app/api/routes_analyze.py` and populates
`app/api/schemas.py` (`AnalyzeResponse`, `ErrorDetail`), exposing
`POST /api/v1/analyze` as the first HTTP boundary above Stage 13's
`analyze(path) -> AnalysisResult`. The route accepts a
`multipart/form-data` PCAP/PCAPNG upload, streams it to a uniquely
named temporary file, calls `analyze()` exactly once, maps the result
to `AnalyzeResponse`, and always removes the temporary file
afterward - on success, on a handled ingestion error, and on an
unexpected exception alike. This is pure adapter code: no detection,
correlation, risk-scoring, or ingestion-validation logic is
implemented, duplicated, or modified anywhere in this route.
Reason (reusing `Finding`, `ProcessingStatistics`, and
`DetectorExecutionError` directly in `AnalyzeResponse` rather than
re-declaring parallel API-only models): Stage 12/13 already designed
these as the stable, JSON-safe contract a future API/UI should
consume (see their own module docstrings) - duplicating their fields
here would only add a second copy that could silently drift from the
real one, with no benefit. The one deliberate difference is
`filename`, which replaces `AnalysisResult.input.path` - the server's
internal temporary upload path is never returned to a client, only
the client-supplied original filename.
Reason (`INVALID_INPUT` surfaced as an HTTP error, not a 200 body):
so a client can branch on ordinary HTTP status codes rather than
always inspecting a body-level status field, and so the same
`IngestionErrorCode` the ingestion layer already assigned drives the
mapping - `OVERSIZED_CAPTURE` -> 413, `UNSUPPORTED_FORMAT` -> 415,
`CORRUPTED_CAPTURE`/`EMPTY_CAPTURE` -> 422 - never a second,
independent classification of the same failure. `FILE_NOT_FOUND` and
`UNREADABLE_FILE` are deliberately excluded from this client-facing
map: the server alone controls the temporary upload path, so a client
can never trigger them through normal use, and if they occur it is
treated as an internal failure (500), not a client input error.
Reason (chunked streaming to disk with an early size-limit check,
rather than writing the whole upload first): reuses the SAME
`Settings.max_capture_file_size_bytes` limit `validate_capture`
already enforces (no second, undocumented number), but rejects an
oversized upload while it is still being written, rather than only
after the entire file has already landed on disk.
Reason (a client-safe, fixed message per `IngestionErrorCode` instead
of forwarding `IngestionError.message` verbatim): several of those
messages embed the file path they were validating (e.g. the
`FILE_NOT_FOUND` message format is `"No file found at '{path}'"`),
which for this route is always the server's own internal temporary
path - never something a client should see.
Reason (no separate `test_api_analyze.py` mocking of the whole
application stack): every Stage 14 test drives the real FastAPI
`TestClient` against the real route, the real `analyze()`, and the
same Scapy-generated `conftest.py` fixtures every other stage's tests
already use - mocking is used in exactly two tests, both to simulate
an unexpected internal exception from `analyze()` itself, which
cannot otherwise be triggered through a valid or invalid capture file.
Status: Accepted.

## ADR-026
Decision: Stage 15 adds `app/reporting/` (`report_renderer.py`,
`templates/report.html.j2`) - `render_html_report(result, filename,
generated_at=None) -> str` renders an existing `AnalysisResult`
(Stage 13) as a static, self-contained HTML investigation report. This
is a pure formatting layer: it performs no detection, correlation, or
risk-scoring logic, re-derives nothing, and reads no field that
doesn't already exist on `AnalysisResult`/`Finding`. `routes_analyze.py`
gained a second route, `POST /api/v1/analyze/report`, which shares the
exact same upload/temp-file/error-handling path as
`POST /api/v1/analyze` (extracted into `_analyze_uploaded_file()`) and
only diverges at the final step - JSON vs. HTML - so the two routes
cannot silently drift apart on error behavior.
Reason (HTML now, PDF explicitly deferred): `docs/ARCHITECTURE.md`'s
roadmap states "Reporting: Jinja2 -> HTML, then PDF on top of the same
template" - this stage delivers exactly the first half. PDF generation
typically needs either a headless-browser dependency or a system-level
library (e.g. WeasyPrint's Pango/Cairo requirement), which is a
materially heavier and more failure-prone addition than this stage's
otherwise-small scope justified. The template is written so a future
PDF stage can render it through a PDF engine unchanged - no HTML-only
shortcuts were taken that would need to be re-done.
Reason (Jinja2 autoescaping is not optional here): several fields
reachable from `AnalysisResult` - `Finding.affected_hosts`,
`Finding.explanation`, `Finding.correlation_reasons[].detail`, the
uploaded `filename` - ultimately originate from attacker-controlled
packet content or a client-supplied filename, not trusted server
data. Without autoescaping, a crafted hostname or DNS-tunneling
payload could inject a `<script>` tag into a report a human later
opens in a browser. `Environment(autoescape=select_autoescape(...))`
is enabled unconditionally; there is no code path that renders any of
these fields without it. Verified directly in
`tests/test_report_renderer.py` with adversarial `<script>`/`<img
onerror=...>` payloads in `affected_hosts`, `explanation`, `filename`,
and a correlation reason's `detail`.
Reason (`generated_at` is an optional, injectable parameter rather
than always reading the clock internally): keeps the renderer testable
for byte-identical output given the same three inputs, matching the
determinism principle already established for every stage below it -
while still defaulting to the real current time for actual API use, so
this is not a purely theoretical parameter.
Reason (shared `_analyze_uploaded_file()` helper, extracted from what
was previously all inline in Stage 14's single `analyze_capture()`):
Phase 3 discipline ("do not duplicate utilities") - without this
extraction, the size-guard, temporary-file lifecycle, and
`IngestionErrorCode`-to-HTTP-status mapping would have needed to be
copied into a second route verbatim, with the two copies free to
silently diverge over time. The refactor is behavior-preserving by
construction - `analyze_capture()`'s own test suite
(`tests/test_api_analyze.py`, all 21 tests) was re-run unmodified
after the refactor and remains fully green.
Status: Accepted.

## ADR-027
Decision: Stage 16 adds `app/evaluation/` (`evaluation_model.py`,
`evaluator.py`, `labeled_cases.py`) - a detector evaluation harness
that measures precision/recall/F1 per detector against a labeled
corpus of synthetic `FeatureSet` cases. This directly implements what
`docs/DETECTION_CATALOG.md` already promised for multiple detectors:
"Stage 16's evaluation harness is where real precision/recall numbers
against test fixtures will eventually justify or adjust these
defaults." `evaluate_detectors(cases, registry)` calls
`DetectionEngine.run()` - the same public entry point
`app.analysis.analyzer` itself uses - once per case; it reads whether
each detector fired, it never reads, changes, or tunes any detector's
actual threshold or logic. No detector's default configuration was
modified by this stage.
Reason (package sits beside `app/api/`/`app/reporting/`, not inside
the ingestion->analysis chain): this is backend engineering/QA
tooling, consumed by nobody at HTTP request time - it operates at the
same layer each detector's own test file already does (constructing
`FeatureSet` objects directly), just aggregated across many cases
instead of one assertion per test. No new API endpoint was added; this
stage is explicitly not user-facing.
Reason (`precision`/`recall`/`f1` are `Optional[float]`, `None` on a
zero denominator, never a fabricated `0.0`): a detector that was never
expected to fire in any labeled case has an undefined precision, not a
precision of zero - collapsing "never tested" and "tested and failed"
into the same number would misrepresent what was actually measured.
Verified directly with dedicated zero-denominator unit tests in
`tests/test_evaluation_harness.py` using two minimal test-double
detectors (`_AlwaysFiresDetector`/`_NeverFiresDetector`), independent
of any real detector's behavior.
Reason (the built-in labeled corpus is explicitly NOT a claim of
statistically rigorous detector validation): 12 synthetic cases (one
positive + one negative per detector) is enough to exercise the
harness itself and give a real, meaningful starting report, but it is
not remotely equivalent to validating detector thresholds against
diverse or real-world traffic. `labeled_cases.py`'s own module
docstring and `tests/test_evaluation_harness.py`'s integration test
both say this explicitly - the harness reaching 1.0 precision/recall
on its own small built-in corpus is a sanity check on the harness and
these specific cases, not a research-grade validation result, and
must never be reported as one.
Reason (one process-safety bug found and fixed while building the
corpus, not a detector bug): the initial `dns_tunneling_negative`
case used exactly 3 identical DNS-lookup flows to port 53, which
accidentally also satisfied `suspicious_outbound`'s rare-port signal
(`<=3` occurrences, inclusive) as an unintended false positive for a
detector this case was never testing. Fixed by increasing the case to
6 flows, with the interaction documented inline in
`labeled_cases.py` so it isn't silently reintroduced. Separately,
`ipaddress.ip_address(...).is_private` treats `203.0.113.0/24`
(TEST-NET-3, reserved for documentation) as private, which
initially caused `suspicious_outbound`'s own positive case to never
fire (it require an internal->external flow) - fixed by using a
genuinely non-private address (`93.184.216.34`) for that case. Both
were caught by this stage's own sanity check against the real
detectors before the formal test suite was written, not silently
left in the corpus.
Status: Accepted.
## ADR-028
Decision: Stage 26 adds `backend/app/api/routes_evaluation.py` — a
single `GET /api/v1/evaluation` route, registered in `main.py`
alongside the existing `health`/`analyze` routers. It is a thin HTTP
adapter, structurally identical in spirit to `routes_analyze.py`'s own
adapters: it calls `app.analysis.analyzer.build_default_registry()`,
`app.evaluation.labeled_cases.build_default_corpus()`, and
`app.evaluation.evaluator.evaluate_detectors()` — the same functions
`tests/test_evaluation_harness.py` already exercised — and returns the
resulting `EvaluationReport` as JSON. No metric is computed,
duplicated, or reinterpreted at this layer; no detector, threshold,
correlation, or scoring logic is touched.
Reason (why now, reversing ADR-027's "not user-facing" framing): the
harness itself is unchanged; ADR-027 was correct that Stage 16 had no
legitimate frontend-consumable boundary. Stage 26 explicitly
authorizes adding exactly that boundary - a minimal, read-only surface
- rather than fabricating evaluation data in the frontend or
duplicating metric computation in TypeScript.
Reason (why no request body/config accepted): the corpus and registry
are always the project's own built-in defaults. A client cannot
influence which cases or detectors are evaluated - this stays a fixed,
reproducible QA surface, not a configurable benchmarking tool.
Reason (why no caching layer): the built-in corpus is 12 small,
synthetic, in-memory `FeatureSet` cases with no file I/O — safe and
cheap enough to compute fresh on every request, since
`evaluate_detectors()` never mutates the registry or a detector it is
given (see ADR-027).
Reason (why no field-level sanitization, unlike `routes_analyze.py`'s
`_sanitize_detector_errors`): `EvaluationReport`/`DetectorMetrics`
never carry filesystem paths or raw exception text in the first place
- only an unexpected failure inside the harness itself is caught and
mapped to a generic 500, mirroring `routes_analyze.py`'s own
internal-error handling.
Status: Accepted.
## ADR-029
Decision: Stage 27's mobile navigation drawer (`layout/Sidebar.tsx`)
manages its own focus entirely with plain React refs and a
`useEffect`-driven Tab-key listener — no `focus-trap-react` or similar
dependency. On open, focus moves to the drawer's own close button; on
close, focus returns to whatever element triggered the open; while
open, Tab/Shift+Tab wrap within the drawer's own
`querySelectorAll`-discovered focusable elements.
Reason: the project's dependency-discipline rule (see multiple prior
ADRs) requires justifying any new dependency, and a full focus-trap
library is unjustified for a single, structurally simple drawer with
a small, static set of focusable children (one close button + five
nav buttons) — the entire implementation is under 30 lines and fully
contained in the one file that already owns the drawer's open/close
state, with no new props threaded through `AppShell`/`TopBar`.
Reason (why not `role="dialog"`/`aria-modal`): the same `<nav>` element
is the persistent, non-modal desktop sidebar at `lg`+ — changing its
role would misrepresent it as a dialog even when it isn't acting as
one, so modality is communicated behaviorally (focus trap + backdrop
click + Escape), never by an ARIA role that only applies part of the
time.
Status: Accepted.

## ADR-030
Decision: Stage 27 adds one shared `design-system/
VisuallyHiddenStatus.tsx` component — a persistent, always-mounted
`role="status" aria-live="polite"` region — rather than one-off
`aria-live` `<div>`s per page, and rather than reusing `Alert`
(`role="alert"`) or `Spinner` (`role="status"`, but unmounted on
completion) for success announcements.
Reason: `Alert`'s assertive `role="alert"` is correct for errors
(interrupt-worthy) but wrong for routine success messages, which
should be polite (non-interrupting); `Spinner` already announces
"working…" but disappears on completion, so screen reader users never
hear the outcome without a separate mechanism. A single shared,
always-mounted component keeps the announcement pattern consistent
and avoids the well-known screen-reader pitfall of mounting/unmounting
a live region losing the very next announcement made into it.
Reason (why not announce every state, including idle): the master
prompt is explicit that announcements should cover meaningful
transitions only, not every visual change — idle states render an
empty message (announcing nothing) rather than being conditionally
unmounted.
Status: Accepted.