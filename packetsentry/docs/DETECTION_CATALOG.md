# PacketSentry — Detection Catalog

Authoritative reference for every detector. All six are now
implemented as of Stage 10 (Port Scan: Stage 7; DNS Tunneling: Stage
8; Beaconing: Stage 9; Brute Force, Suspicious Outbound, ARP Spoofing:
Stage 10).

## Port Scan
- **Status: Implemented (Stage 7)** — `backend/app/detection/detectors/port_scan.py`
- Purpose: flag TCP/UDP traffic patterns consistent with port
  scanning. Never claims attacker identity or intent - only that the
  observed pattern matches scanning behavior, with exact evidence.
- Supported scan types:
  - **Vertical**: one source, one destination host, many distinct
    destination ports within an observation window.
  - **Horizontal**: one source, one destination port, many distinct
    destination hosts within an observation window.
- Input features: `FlowFeatures` only (`src_ip`, `dst_ip`, `dst_port`,
  `transport_protocol`, `start_time`) via the Stage 6 `FeatureSet`
  contract. No packet-level or host-level features are used.
- Algorithm summary: filters to TCP/UDP flows (ICMP excluded - no port
  concept, ADR-017). Groups flows by `(src_ip, dst_ip)` for vertical
  and `(src_ip, dst_port)` for horizontal. Within each group, buckets
  flows into fixed-width time windows anchored to that group's own
  earliest flow (not the whole capture - ADR-017). If a window's
  unique port count (vertical) or unique host count (horizontal) meets
  or exceeds the configured threshold, emits ONE `RawDetection` for
  that group+window (not one per flow - avoids duplicate findings for
  a single scan burst).
- Thresholds (via `DetectorConfig.parameters`, all overridable):
  - `vertical_unique_ports_threshold` — default **20**
  - `horizontal_unique_hosts_threshold` — default **15**
  - `window_seconds` — defaults to `Settings.feature_window_seconds` (60s)
  - These are practical starting heuristics chosen to be clearly above
    ordinary client behavior (a typical browser session touches a
    handful of ports/hosts, not 15-20+), **not empirically validated
    against real-world traffic or academically benchmarked** - this is
    honestly documented, not overclaimed. The Stage 16 evaluation
    harness (`app/evaluation/`) now exists and measures precision/
    recall against a small built-in labeled corpus (see ADR-027) -
    a much larger, more diverse corpus is still needed before these
    defaults could be empirically justified or adjusted.
- Evidence generated: `affected_hosts` (source + target(s)),
  `affected_flow_keys` (every flow contributing to the detection),
  `observed_metrics` (scan_type, unique port/host count, flow count,
  window width), `triggering_conditions` (the exact threshold used),
  human-readable `explanation` naming the source, target(s), observed
  count, and threshold.
- Limitations:
  - `evidence_packet_indices` is always empty - `FlowFeatures` does
    not carry per-packet indices (only `Flow` does, and only
    `packet_indices`/`packet_timestamps`, not per-packet content).
    Wiring packet-level evidence through to detections is a documented
    future improvement, not fabricated here.
  - Does not require TCP SYN-specific behavior to fire (no "SYN scan"
    vs "connect scan" distinction) - the evidence is unique
    port/host count, not flag analysis. A future refinement could add
    flag-based sub-classification without changing this contract.
  - Per-group time windows do not overlap/slide - a scan whose
    activity straddles exactly one window boundary could be split
    across two windows and each half individually miss the threshold.
    Documented, not silently hidden; a sliding-window refinement is a
    reasonable future improvement if evaluation shows it matters.
- False-positive considerations: a single threshold on unique count
  (not "more than one port/host contacted") is the primary defense -
  see `test_ordinary_web_traffic_does_not_trigger`,
  `test_repeated_connections_to_same_port_do_not_trigger`,
  `test_monitoring_like_traffic_below_threshold_does_not_trigger` in
  the test fixture reference below.
- Test fixture reference: `backend/tests/test_port_scan_detector.py`
  (28 tests) - synthetic `FlowFeatures`, no real PCAP required.
- What this detector does NOT prove: that the source is malicious,
  that any scan attempt succeeded, that the source is not an
  authorized vulnerability scanner or monitoring tool, or what the
  scanning host's ultimate intent was. It proves only that the
  described connection pattern was observed in the capture.
- Planned ATT&CK mapping (not implemented yet — later stage):
  Reconnaissance — T1595 Active Scanning (sub-technique assigned only
  when the pattern is unambiguous)

## DNS Tunneling
- **Status: Implemented (Stage 8)** — `backend/app/detection/detectors/dns_tunneling.py`
- Purpose: flag DNS query behavior CONSISTENT WITH possible data
  tunneling over DNS. Never claims confirmed tunneling - DNS tunneling
  cannot be conclusively proven from passive PCAP metadata alone, so
  every detection explicitly says "consistent with possible DNS
  tunneling," never "this is DNS tunneling."
- Input features: `FlowFeatures.dns_query_names`/`dns_query_count`
  (Stage 8's small, generic addition to the Flow/FlowFeatures models -
  see ADR-018) plus `src_ip`, `dst_ip`, `start_time`,
  `transport_protocol` via the Stage 6 `FeatureSet` contract. Entropy
  and character statistics are computed with the generic,
  detector-independent helpers in `app.features.text_features`
  (`shannon_entropy`), not detector-only logic.
- Algorithm summary: filters to UDP flows carrying at least one DNS
  query name (DNS-over-TCP is out of scope - see ADR-018). Extracts
  one event per (source host, query name, flow) tuple, groups events
  by `(src_ip, naive_parent_domain)` (last two dot-separated labels -
  see Limitations), then buckets each group into fixed-width time
  windows anchored to that group's own earliest query (same
  per-group-windowing pattern as PortScanDetector, ADR-017). Within
  each group+window, evaluates FOUR independent signals and requires
  at least `required_signal_count` (default 3 of 4) to be present
  before emitting ONE `RawDetection` for that group+window - never a
  single metric alone, and never one detection per query (aggregates a
  whole burst into one behavioral detection).
- Multi-signal design — the four signals:
  1. **`long_queries`** — the longest query name in the window meets
     `suspicious_query_length_threshold` (chars).
  2. **`high_entropy`** — the highest Shannon entropy among *distinct*
     query names in the window (duplicates don't inflate this) meets
     `entropy_threshold` (bits/char).
  3. **`high_query_volume`** — total query count in the window meets
     `query_count_threshold`.
  4. **`high_query_uniqueness`** — the ratio of distinct query names to
     total queries meets `unique_query_ratio_threshold` (mostly
     distinct subdomains, not repeated lookups).
  A hard, non-configurable floor (`_MIN_EVALUABLE_QUERY_COUNT = 5`,
  intentionally NOT exposed as a threshold — see the code comment)
  skips evaluation entirely below 5 queries in a group+window, because
  at very small counts the uniqueness ratio is trivially 1.0 whenever
  nothing happens to repeat, which could otherwise combine with a
  single unusual query to reach the required signal count on
  essentially no evidence.
- Thresholds (via `DetectorConfig.parameters`, all overridable):
  - `suspicious_query_length_threshold` — default **45** (chars)
  - `entropy_threshold` — default **3.5** (bits/char)
  - `query_count_threshold` — default **30** (queries per window)
  - `unique_query_ratio_threshold` — default **0.8**
  - `required_signal_count` — default **3** (of the 4 signals above)
  - `window_seconds` — defaults to `Settings.feature_window_seconds` (60s)
  - Same honesty as the Port Scan defaults: practical starting
    heuristics, **not empirically validated security boundaries** -
    the Stage 16 evaluation harness (`app/evaluation/`, ADR-027) now
    measures these against a small built-in corpus; a larger,
    real-world-derived corpus is still needed to actually justify or
    adjust these numbers.
- Evidence generated: `affected_hosts` (source + resolver(s)),
  `affected_flow_keys` (every flow contributing to the detection),
  `observed_metrics` (parent domain, query/unique-query counts,
  uniqueness ratio, average/max query length, average/max entropy,
  suspicious query count, window width, the exact `triggered_signals`
  list), `triggering_conditions` (every threshold actually used),
  human-readable `explanation` naming the source, parent domain,
  observed counts, and which signals fired.
- Limitations (all documented in code, not silently hidden):
  - DNS-over-TCP is not parsed (UDP port 53 only) - see ADR-018.
  - Only the first question record of a DNS message is captured; a
    message with multiple chained questions (rare in real-world
    traffic) only contributes its first name.
  - Parent-domain grouping uses the last two labels only, with no
    public-suffix-list awareness - multi-part public suffixes (e.g.
    `co.uk`, `com.au`) group more coarsely than an ideal
    suffix-aware implementation would (documented, not a silent bug).
  - Every query in a flow shares that flow's `start_time` for
    windowing purposes - `FlowFeatures` carries no per-packet
    timestamp, so multiple queries within one flow cannot be
    time-distinguished finer than the flow itself.
  - Shannon entropy over character frequency says nothing about
    whether a string is actually base32/base64/hex-encoded data, and
    is one signal among several - never proof of encoding or
    tunneling alone (see `app/features/text_features.py` docstring).
  - `evidence_packet_indices` is always empty, for the same reason as
    Port Scan - `FlowFeatures` carries no per-packet indices.
- False-positive considerations: requiring a *combination* of signals
  (never a single metric) is the primary defense - CDNs, cloud
  platforms, telemetry systems, and dynamic/generated hostnames can
  each satisfy ONE signal (long OR high-volume OR repeated) without
  satisfying enough of the other three to reach the required count.
  See `test_cdn_like_traffic_does_not_trigger` and
  `test_cloud_like_generated_hostname_does_not_trigger` in the test
  fixture reference below. This is a heuristic behavioral signal, not
  a statistical confidence, probability, or malware-likelihood score.
- Test fixture reference: `backend/tests/test_dns_tunneling_detector.py`
  (38 tests, including two small fixture-verification tests that
  independently confirm the entropy test inputs behave as claimed) and
  `backend/tests/test_text_features.py` (15 tests) - synthetic
  `FlowFeatures`/strings only, no real PCAP or live DNS data.
- What this detector does NOT prove: that tunneling actually occurred,
  that any data was actually exfiltrated or delivered, that the source
  is compromised, or that the parent domain is malicious. It proves
  only that the described DNS query pattern was observed in the
  capture.
- Planned ATT&CK mapping (not implemented yet — later stage):
  Command and Control — T1071.004 DNS (confidence capped at Medium;
  optional secondary T1048 mapping for high-volume cases only). This
  detector does not own that mapping - see "No ATT&CK yet" in the
  Stage 8 execution notes.

## Beaconing
- **Status: Implemented (Stage 9)** — `backend/app/detection/detectors/beaconing.py`
- Purpose: flag repeated outbound communication CONSISTENT WITH
  periodic automated communication ("beaconing"). Never claims a C2
  channel or malicious intent - the explanation explicitly states PCAP
  metadata alone does not establish malicious intent, and names
  legitimate periodic traffic (NTP, health checks, telemetry, update
  mechanisms, API polling) as an expected source of similar patterns.
- Supported protocols: TCP and UDP. **ICMP is deliberately excluded**
  - it has no destination-port concept to group on, and treating ICMP
  echo periodicity as beaconing evidence would need its own
  justification and test coverage this stage does not build (ADR-019).
- Grouping: `(source IP, destination IP, destination port, transport
  protocol)`. Each `FlowFeatures.start_time` is treated as one
  connection/communication event - unlike Port Scan (ADR-017) and DNS
  Tunneling (ADR-018), grouping does NOT use fixed-width time windows;
  each group's full interval sequence is evaluated once (see ADR-019
  for why). Reverse-direction traffic naturally forms its own separate
  group (swapped src/dst) and never contaminates the forward sequence.
- Timing methodology: per-connection start times are sorted, and
  inter-arrival intervals between successive connections are computed
  via the generic `app.features.timing_stats.compute_interval_statistics`
  helper (mean/median/stddev/min/max/coefficient-of-variation) - the
  same generic module future detectors can reuse, not detector-only
  logic. `coefficient_of_variation` is `stddev / mean`; `None` (never
  fabricated) when fewer than 2 intervals exist or the mean is exactly
  0.
- Hard gates (BOTH must pass before any signal is evaluated - these
  directly enforce "sustained," rather than inferring it from a window
  count):
  - `minimum_observations` — default **6** connections in the group
  - `minimum_duration_seconds` — default **180** (3 minutes) span
    between the first and last observed connection
- Signals (require at least `required_signal_count`, default **2 of
  3**):
  1. **`low_interval_variance`** — interval coefficient of variation
     `<= max_interval_coefficient_of_variation` (default **0.5**)
  2. **`bounded_jitter`** — every interval falls within
     `median * (1 ± max_interval_jitter_ratio)` (default ratio
     **1.0**, i.e. every interval within [0.5x, 2x] of the median) -
     real automated communication commonly has jitter (a fixed 60s
     timer with ±5s noise, say), so this is a tolerance band, not
     exact-equality
  3. **`consistent_traffic_shape`** — coefficient of variation of
     forward `total_packet_count` across the group's flows
     `<= max_packet_count_coefficient_of_variation` (default **0.75**,
     deliberately generous - a secondary/weak signal only; encrypted
     traffic with variable payload sizes is expected, not penalized)
- Thresholds (via `DetectorConfig.parameters`, all overridable):
  `minimum_observations`, `minimum_duration_seconds`,
  `max_interval_coefficient_of_variation`, `max_interval_jitter_ratio`,
  `max_packet_count_coefficient_of_variation`, `required_signal_count`.
  Same honesty as every other detector's defaults: practical starting
  heuristics, **not empirically validated security boundaries**.
- Evidence generated: `affected_hosts` (source + destination),
  `affected_flow_keys` (every contributing flow),
  `observed_metrics` (destination port, protocol, observation count,
  interval count, duration, mean/median/stddev/min/max interval,
  interval CV, packet-count CV, the exact `triggered_signals` list),
  `triggering_conditions` (every threshold used), human-readable
  `explanation` naming the source, destination, port, protocol,
  observed counts/duration, and median interval/CV - in the style
  "Observed N communications from X to Y:port over Ns... consistent
  with automated periodic communication; PCAP metadata alone does not
  establish malicious intent."
- False-positive philosophy (the primary design problem for this
  detector - see ADR-019 for the full reasoning): the detector does
  NOT attempt to distinguish legitimate periodic services from
  beaconing via any allowlist, reputation check, or protocol-specific
  heuristic (out of scope - would require external threat-intel data).
  Resistance instead comes from (a) the two hard gates filtering out
  short/sparse traffic, and (b) requiring multiple signals together.
  Traffic that rotates across several destinations (e.g. an NTP client
  querying a server pool, or an API client polling several endpoints)
  naturally produces too few observations per single destination to
  pass the minimum-observations gate - this is the actual real-world
  distinguishing factor in those cases, not a special-cased detection
  rule. See `test_ntp_like_server_rotation_does_not_trigger_per_destination`
  and `test_api_polling_across_multiple_endpoints_does_not_trigger`.
- **Documented, accepted limitation**: a single, fixed, genuinely
  sustained and highly regular destination (e.g. a monitoring agent
  with a hardcoded collector address, exactly as much as an actual
  beacon) IS NOT distinguishable from this detector's perspective -
  PCAP metadata alone cannot make that distinction, and the detector
  does not claim to. See
  `test_highly_regular_single_destination_traffic_can_trigger_and_this_is_documented`
  in the test suite, which asserts and documents this behavior
  explicitly rather than hiding it. This is the single most important
  caveat an investigator using this detector's output should know.
- Test fixture reference: `backend/tests/test_beaconing_detector.py`
  (45 tests) and `backend/tests/test_timing_stats.py` (16 tests) -
  synthetic `FlowFeatures`/timestamp sequences only, never real PCAP
  or live traffic; every scenario's expected outcome was independently
  cross-checked with a standalone pure-Python reimplementation of the
  signal logic before being encoded as a test (see
  DEVELOPMENT_LOG.md's Stage 9 entry).
- What this detector does NOT prove: that any C2 channel exists, that
  the destination is malicious, that the source is compromised, or
  that observed regularity is anything other than routine automated
  software behavior. It proves only that the described connection
  timing pattern was observed in the capture.
- Planned ATT&CK mapping (not implemented yet — later stage): Command
  and Control — T1071 / T1571 depending on observed protocol and port.
  This detector does not own that mapping - see "No ATT&CK" in the
  Stage 9 execution notes.

## Brute Force
- **Status: Implemented (Stage 10)** — `backend/app/detection/detectors/brute_force.py`
- Purpose: flag a burst of connection attempts from one source to one
  destination/port commonly associated with authentication, consistent
  with POSSIBLE brute-force or credential-guessing activity.
- **Critical limitation, stated up front**: this is a
  CONNECTION-METADATA-ONLY heuristic. PacketSentry performs no
  application-layer/payload inspection anywhere in this architecture
  (no SSH banner parsing, no FTP response codes, no HTTP auth headers).
  It therefore NEVER claims that authentication was actually attempted
  (only that connections occurred in a pattern consistent with
  attempts), that any attempt succeeded or failed, or that credentials
  were compromised. Username/password-cycling evidence is not
  implemented, since usernames are never observable without payload
  inspection.
- Input features: `FlowFeatures` (`src_ip`, `dst_ip`, `dst_port`,
  `transport_protocol`, `start_time`, `end_time`, `duration_seconds`,
  `total_packet_count`) via the Stage 6 `FeatureSet` contract.
- Algorithm summary: filters to TCP flows whose `dst_port` is in a
  configurable set of commonly-authenticated ports (default: 22 SSH,
  21 FTP, 23 Telnet, 3389 RDP, 445 SMB, 3306 MySQL, 1433 MSSQL, 5432
  Postgres - a heuristic starting list, not a claim about what IS or
  isn't authentication traffic). Groups by `(src_ip, dst_ip, dst_port)`
  and clusters each group's flows by GAP between consecutive attempts
  (corrected post-Stage-10; see ADR-021) - NOT fixed-grid time-window
  bucketing like Port Scan (ADR-017) / DNS Tunneling (ADR-018). A
  sustained burst of rapid attempts stays one cluster regardless of its
  total span or absolute position in the capture; two genuinely
  separate bursts (with a gap between them exceeding
  `observation_window_seconds`) are still correctly split apart. Within
  each cluster, requires `minimum_attempts` connections (hard gate) AND
  at least `required_signal_count` of 2 secondary signals: `short_sessions`
  (average flow duration below a threshold - attempts are typically
  brief) and `consistent_connection_shape` (packet-count coefficient of
  variation below a threshold, reusing the generic
  `app.features.timing_stats.coefficient_of_variation` helper from
  Stage 9 - repeated attempts often look structurally similar). Volume
  alone is never sufficient - "many TCP connections happened" must
  also look structurally like a burst of quick, similar attempts.
- Thresholds (via `DetectorConfig.parameters`, all overridable):
  `authentication_ports` (default listed above),
  `minimum_attempts` (default **8**),
  `observation_window_seconds` (default **60**),
  `max_average_session_seconds` (default **5.0**),
  `max_packet_count_coefficient_of_variation` (default **0.5**),
  `required_signal_count` (default **1** of 2). Heuristic starting
  values, not empirically validated security boundaries.
- Evidence: `affected_hosts` (source + destination),
  `affected_flow_keys` (every attempt flow), `observed_metrics`
  (destination port, attempt count, window width, average session
  duration, packet-count CV, `triggered_signals`), `triggering_conditions`,
  and an `explanation` naming the source, destination, port, attempt
  count, window, and average duration - explicitly stating no payload
  was inspected and no success/failure claim is made.
- False-positive considerations: normal long-lived interactive
  sessions (e.g. an admin's real SSH session) fail the short-session
  and volume gates; reconnects from network instability that produce
  long, highly-variable-shaped sessions fail both secondary signals
  even if the count gate is met. See
  `test_normal_long_admin_session_does_not_trigger` and
  `test_reconnects_with_long_variable_sessions_do_not_trigger`.
- Test fixture reference: `backend/tests/test_brute_force_detector.py`
  (27 tests) - synthetic `FlowFeatures` only.
- What this detector does NOT prove: that authentication was actually
  attempted, that any attempt succeeded or failed, that credentials
  were compromised, or that the source is malicious - only that a
  connection-attempt pattern consistent with brute force was observed.
- Planned ATT&CK mapping (not implemented yet — later stage):
  Credential Access — T1110 Brute Force (sub-technique only when the
  target protocol/pattern is identifiable; never maps to authentication
  outcome, since this detector never observes one).

## Suspicious Outbound Communication
- **Status: Implemented (Stage 10)** — `backend/app/detection/detectors/suspicious_outbound.py`
- Purpose: an intentionally WEAK, low-confidence analyst-triage signal
  surfacing outbound communication from an internal host to a
  destination/port that is genuinely RARE within this specific
  capture. Explicitly NOT a claim of malicious command-and-control,
  attacker infrastructure, or compromise - every explanation says so.
  No ATT&CK mapping is assigned by this detector (a later correlation
  layer, e.g. combined with a Beaconing finding, may make that call -
  this detector never does).
- **Offline guarantee**: performs no external reputation, threat-intel,
  or DNS lookup of any kind - rarity is measured purely against this
  capture's own traffic distribution using Python's standard
  `ipaddress` module (`IPv4Address.is_private`) for internal/external
  classification. Works with zero network access.
- **Classification note**: `is_private` correctly treats the RFC 5737
  documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
  as non-public, the same as RFC 1918 - those addresses were never
  meant to represent real internet destinations, so this is the
  intended, correct behavior for a real capture (which would
  essentially never contain such traffic). This was initially masked
  in Stage 10's own test suite, which mistakenly used those same
  documentation-range addresses as synthetic "external" stand-ins -
  corrected post-Stage-10 by using genuinely public addresses in the
  tests instead (see ADR-021); the detector implementation itself was
  never wrong.
- Input features: every `FlowFeatures` in the capture (for capture-wide
  rarity statistics) via the Stage 6 `FeatureSet` contract.
- Algorithm summary: first computes capture-wide frequency counters -
  how many flows (regardless of grouping) shared each `dst_ip`, and
  how many shared each `dst_port` - across the ENTIRE capture. Then
  filters to flows where `src_ip` is private and `dst_ip` is NOT
  private (internal-to-internal and external-to-external traffic is
  out of scope entirely), groups by `(src_ip, dst_ip, dst_port,
  protocol)`, and for each group checks whether `rare_destination`
  (that `dst_ip`'s capture-wide count is at or below a threshold) or
  `rare_port` (that `dst_port`'s capture-wide count is at or below a
  threshold) holds - requiring only `required_signal_count` (default 1
  of 2) by design, since this signal is deliberately permissive rather
  than a strict multi-signal AND like the other detectors.
  **Deliberately NOT implemented**: "new/first-seen = suspicious" as a
  rule on its own - a destination is flagged only for genuine
  statistical rarity relative to the whole capture, not mere novelty.
- Thresholds (via `DetectorConfig.parameters`, all overridable):
  `rare_destination_count_threshold` (default **2**),
  `rare_port_count_threshold` (default **3**),
  `required_signal_count` (default **1** of 2 - intentionally
  permissive, matching this detector's "weak signal" design intent).
- Evidence: `affected_hosts` (source + destination),
  `affected_flow_keys`, `observed_metrics` (destination port, protocol,
  flow count, total packets/bytes, first-seen timestamp,
  `destination_total_capture_count`, `port_total_capture_count`,
  `triggered_signals`), `triggering_conditions`, and an `explanation`
  stating the observed rarity counts and explicitly disclaiming
  malicious-intent inference and any external reputation lookup.
- False-positive considerations: ordinary busy browsing/API traffic -
  many flows spread across several destinations sharing a common port
  (e.g. 443) - has neither a rare destination (repeated IPs) nor a
  rare port (443 used constantly), so it does not trigger. See
  `test_common_repeated_https_destinations_do_not_trigger` and
  `test_rare_outlier_amid_common_cdn_traffic_is_isolated` (which shows
  the CDN traffic itself stays clean while a genuinely rare outlier in
  the same capture is still caught).
- Test fixture reference:
  `backend/tests/test_suspicious_outbound_detector.py` (22 tests) -
  synthetic `FlowFeatures` only, zero network calls.
- What this detector does NOT prove: that the destination is
  malicious, that any command-and-control channel exists, or that the
  source is compromised - only that this specific destination/port
  combination was statistically rare within this capture, which may or
  may not be interesting to an analyst.
- Planned ATT&CK mapping: **None by default** — evidence is
  insufficient on its own; may contribute to a *different* finding's
  mapping if correlated (e.g. with Beaconing) by a later stage. This
  detector's own output is never ATT&CK-mapped.

## ARP Spoofing
- **Status: Implemented (Stage 10)** — `backend/app/detection/detectors/arp_spoofing.py`
- Purpose: flag a CONFLICTING IP<->MAC mapping - the same IP address
  observed associated with more than one distinct MAC address within
  the capture. Evidence of a conflict only; NEVER claims confirmed
  spoofing, successful interception, credential theft, traffic
  capture, attacker identity, or actual man-in-the-middle impact -
  passive single-capture data cannot establish any of those. Every
  explanation states the legitimate alternative causes explicitly
  (DHCP reassignment, VM migration/failover, load balancers, duplicate
  IP misconfiguration).
- Input features: `ArpObservation` (Stage 10's new
  `FeatureSet.arp_observations` - see ADR-020) - `sender_ip`,
  `sender_mac`, `timestamp`, `packet_index`, `is_gratuitous`. ARP is
  never modeled as a Flow (Stage 4), so this detector does not consume
  `FlowFeatures` at all - the only Stage 10 detector that doesn't.
- Algorithm summary: groups every `ArpObservation` by `sender_ip`. For
  each IP, if fewer than 2 distinct `sender_mac` values were ever
  observed claiming it, there is no conflict (a single, consistent
  mapping is exactly what's expected) - skipped entirely, not flagged.
  If 2+ distinct MACs were observed AND the total observation count
  meets `minimum_mapping_observations` (a hard gate against a single
  fleeting glimpse of each MAC), evaluates 2 secondary signals:
  `repeated_conflict` (total observations at or above a second,
  higher threshold - the conflict wasn't a one-off blip) and
  `rapid_change` (the shortest time gap between two consecutive
  observations that actually used DIFFERENT MACs is at or below a
  window - an ACTIVE/ongoing conflict, not a slow legitimate
  transition over hours). Requires at least `required_signal_count`
  (default 1 of 2). `is_gratuitous` (sender_ip == target_ip, an
  unsolicited mapping announcement) is recorded in the evidence as
  informational context but does not gate detection on its own.
- Thresholds (via `DetectorConfig.parameters`, all overridable):
  `minimum_mapping_observations` (default **3**),
  `repeated_conflict_threshold` (default **4**),
  `rapid_change_window_seconds` (default **300**, 5 minutes),
  `required_signal_count` (default **1** of 2).
- Evidence: `affected_hosts` (the IP plus every distinct MAC involved),
  `evidence_packet_indices` (every contributing ARP packet - the only
  Stage 10 detector that populates this honestly, since packet indices
  genuinely are available for ARP; `affected_flow_keys` is always `[]`
  since ARP has no Flow representation), `observed_metrics` (the IP,
  the list of observed MACs, per-MAC observation counts, distinct-MAC
  count, total observations, first/last seen, minimum flip gap,
  gratuitous-observation count, `triggered_signals`),
  `triggering_conditions`, and an `explanation` in the style "Potential
  ARP spoofing: IP X was observed associated with MAC A and MAC B..."
  followed by an explicit list of legitimate alternative causes and a
  statement that attacker identity/interception cannot be confirmed.
- False-positive considerations: a slow, one-time legitimate DHCP
  reassignment (2 MACs, but few total observations and a gap of hours
  between them) fails both the repeated-conflict and rapid-change
  signals. See `test_legitimate_slow_dhcp_change_does_not_trigger`.
- Test fixture reference: `backend/tests/test_arp_spoofing_detector.py`
  (24 tests) and `backend/tests/test_arp_features.py` (8 tests, for the
  new `extract_arp_observations` feature-extraction function) -
  synthetic `ArpObservation`/`Packet` objects only.
- What this detector does NOT prove: that spoofing actually occurred,
  that any traffic was intercepted, that a specific host is the
  attacker, or that the mapping change was malicious rather than a
  routine infrastructure event - only that a conflicting mapping was
  observed with the stated evidence.
- Planned ATT&CK mapping (not implemented yet — later stage):
  Credential Access, Collection — T1557.002 ARP Cache Poisoning.

---

Each entry above will be expanded, once its detector is implemented,
to include: purpose, inputs, detection logic summary, documented
thresholds, evidence generated, limitations, and its test fixture
reference — per the Stage 0 detection-engine design.

---

## Feature Catalog (Stage 5)

Features describe observed behavior only — no detector, threshold, or
verdict lives here. Implemented in `backend/app/features/`.

### Flow features (`extract_flow_features`, one `Flow` → one `FlowFeatures`)

| Feature | Meaning | Source | Limitation |
|---|---|---|---|
| `total/forward/reverse_packet_count`, `*_byte_count` | Volume in each direction | `Flow` counters | None |
| `forward_reverse_packet_ratio`, `forward_reverse_byte_ratio` | Directional imbalance | Computed | `None` (not 0/inf) when reverse count is 0 |
| `bytes_per_packet` | Average packet size | Computed | `None` if 0 packets (shouldn't occur for a real flow) |
| `packets_per_second`, `bytes_per_second` | Traffic rate | Computed | `None` for zero-duration flows — future beaconing/scan detectors |
| `tcp_flags` | Which TCP flags/combos were seen anywhere in the flow | Passed through from `Flow.tcp_flags` (Stage 3's normalized booleans) | `None` for non-TCP flows |
| `dns_query_names`, `dns_query_count` | Forward-direction DNS query names observed in the flow (Stage 8) | Passed through from `Flow.dns_query_names` unchanged | Empty for the overwhelming majority of flows (non-DNS); DNS-over-TCP not captured (ADR-018) |
| `inter_arrival_{mean,min,max,stddev,median}_seconds` | Timing regularity between packets | Computed from `Flow.packet_timestamps` (sorted first) | `None` if <2 packets — future beaconing detector |

Stage 9 adds a separate, generic `app/features/timing_stats.py`
module (`coefficient_of_variation`, `compute_interval_statistics`) -
the same kind of math as the `inter_arrival_*` row above, but operating
on any timestamp/value sequence, so it can be applied BETWEEN flows
(e.g. `BeaconingDetector`'s per-connection interval timing) without a
detector duplicating the calculation. See `DETECTION_CATALOG.md`'s
Beaconing entry and ADR-019.

Stage 10 adds `app/features/arp_features.py::extract_arp_observations()`
and the `ArpObservation` model, populating a new
`FeatureSet.arp_observations` field. Unlike every feature above, this
is extracted directly from `Packet` rather than `Flow`/`FlowFeatures` -
ARP has no Flow representation (Stage 4). See ADR-020 and the ARP
Spoofing entry above.

### Host features (`extract_host_features`, many `Flow` → `dict[ip, HostFeatures]`)

| Feature | Meaning | Future detector relevance |
|---|---|---|
| `outbound_flow_count` | Flows this host initiated | Scanning, brute force |
| `unique_destination_ips`, `unique_destination_ports` | Breadth of contact | Port/host scanning |
| `tcp/udp/icmp_flow_count` | Protocol mix | Suspicious outbound, general profiling |
| `total_packet_count`, `total_byte_count` | Aggregate volume | Exfiltration heuristics |
| `first_seen`, `last_seen` | Activity span | Attack story timeline (later stage) |

### Window features (`extract_window_features`, many `Flow` → `list[WindowFeatures]`)

| Feature | Meaning | Future detector relevance |
|---|---|---|
| `flow_count`, `packet_count`, `byte_count` per window | Activity rate over time | Beaconing periodicity, volume spikes |
| `unique_destination_ips/ports` per window | Breadth over time | Scanning burst detection |

Window width is configuration-driven (`Settings.feature_window_seconds`,
default 60s) — never hardcoded per-detector.

---

## Detection Framework (Stage 6)

The framework (`backend/app/detection/`) that Stages 7–10's real
detectors plug into. All six detectors - Port Scan (Stage 7), DNS
Tunneling (Stage 8), Beaconing (Stage 9), Brute Force, Suspicious
Outbound, and ARP Spoofing (Stage 10) - are implemented against it;
see their entries above.

- `Detector` (ABC): `metadata` (`DetectorMetadata`: id, display name,
  category, description, required feature scopes) + `detect(features,
  config) -> list[RawDetection]`.
- `DetectorConfig`: `enabled` (bool) + `parameters` (dict, empty by
  default — no detector's real thresholds are populated here).
- `RawDetection`: evidence-first — `observed_metrics`,
  `triggering_conditions`, `explanation`, `evidence_packet_indices`,
  `affected_flow_keys`, `affected_hosts`, optional `confidence`
  (never fabricated). Not a scored/ATT&CK-mapped Finding.
- `DetectorRegistry`: deterministic order, explicit duplicate-ID error.
- `DetectionEngine`: runs enabled detectors, isolates failures into
  structured `DetectorExecutionError` entries without losing other
  detectors' results.

All six planned detectors are now implemented (see their entries
above). Each implements `Detector`, registers with a
`DetectorRegistry`, and consumes
`FeatureSet` — never Scapy, never raw packets.
---

## Evidence Correlation (Stage 11)

**Status: Implemented** — `backend/app/correlation/`
(`correlation_model.py`, `correlator.py`)

Sits ABOVE the detection layer, never inside it: a separate package
that consumes the `list[RawDetection]` a caller already obtained from
`DetectionEngine.run().detections` and groups related detections into
`CorrelatedFinding`s. `DetectionEngine` itself, `DetectorRegistry`, and
all six detectors are completely unmodified by this stage - see
ADR-022 for the full reasoning.

- Purpose: move from "multiple independent detections" toward
  "multiple observations that can be presented together as one
  correlated finding" - without ever fabricating severity, confidence,
  ATT&CK mapping, attacker identity, or a compromise/malicious-intent
  claim. A finding only states WHICH detections are related and WHY,
  in terms of the actual evidence each detection already carried.
- Entry point: `correlate(detections: list[RawDetection], config:
  CorrelationConfig | None = None) -> list[CorrelatedFinding]`.
- Correlation rules (deterministic, no ML, no randomness):
  1. **`shared_flow_evidence`** / **`shared_packet_evidence`** - any
     overlap between two detections' `affected_flow_keys` or
     `evidence_packet_indices` always correlates them, unconditionally
     - direct, unambiguous evidence overlap needs no threshold.
  2. **`same_source_temporal_proximity`** - two detections sharing the
     same primary host (`affected_hosts[0]`, a convention every one of
     the six existing detectors already follows - verified by
     inspection, not assumed) correlate ONLY IF both have an
     `observed_at` and the gap between them is within
     `temporal_correlation_window_seconds` (default **300s** / 5
     minutes). Same host alone, with no time bound, would merge
     unrelated behavior from opposite ends of a long capture into one
     artificial finding - explicitly excluded (see ADR-022).
- Grouping is **transitive**: standard connected-components over a
  graph where detections are nodes and the rules above are edges (a
  small, dependency-free union-find - no graph library). If A
  correlates with B and B correlates with C, all three land in one
  finding even if A and C alone share no direct relationship.
- **Complete partition guarantee**: every input detection appears in
  exactly one output finding - either as part of a genuine
  multi-detection correlation, or alone in a singleton finding
  explicitly marked `is_correlated=False`. Correlation never silently
  drops a detection.
- Deliberately NOT implemented: "same source host" alone (no time
  bound) as a trigger, and "shared destination context" (flagged in
  the Stage 11 brief itself as needing careful handling; the current
  `affected_hosts` evidence shape is inconsistent across detectors —
  source+destination for the five flow-based detectors, an IP plus
  MAC addresses for ARP Spoofing — so isolating "destination" cleanly
  isn't yet possible without a broader evidence-model change, out of
  scope for this stage). See ADR-022.
- Configuration: `CorrelationConfig.temporal_correlation_window_seconds`
  (default 300.0) - the only exposed threshold, deliberately minimal
  per the Stage 11 brief's own caution against configuration that
  merely "sounds useful."
- Evidence preserved per finding: `detections` (the full, original
  `RawDetection` objects - detector IDs, explanations, evidence,
  metrics, everything - never discarded or summarized away),
  `correlation_reasons` (deduplicated, each naming the specific shared
  flow key / packet index / host+gap that justified the link),
  `detector_ids` (sorted, distinct), `primary_host` (only set when
  every member shares the exact same host, `None` otherwise - never
  guessed), `observed_at_range`, and a human-readable `explanation`
  that explicitly states multi-detection findings do NOT confirm a
  coordinated attack, attacker identity, or compromise.
- Determinism: detections are sorted into a canonical order before any
  grouping; findings are sorted by `(earliest observed_at, detector
  IDs, -member count)`; `finding_id`s (`finding-0001`, `finding-0002`,
  ...) are assigned sequentially only after that final sort - so
  identical input (regardless of original ordering) always produces
  identical output, verified directly with an input-order-reversal
  test.
- Offline guarantee: no HTTP, DNS, or external-service calls anywhere
  in this package (there is nothing in it that could make one) - pure
  in-memory grouping over data PacketSentry already produced.
- Future extensibility: the boundary is intentionally clean for a
  future external-intelligence enrichment layer (e.g. VirusTotal, not
  implemented and not planned for any near stage) to annotate a
  `CorrelatedFinding` from the outside, without this package or any
  detector needing to change - no provider-specific field, API client,
  or empty placeholder class exists anywhere in Stage 11's code.
- Test fixture reference: `backend/tests/test_correlation.py` (35
  tests) - synthetic `RawDetection` objects only, entirely independent
  of any real detector's actual logic.
- What this layer does NOT prove: that correlated detections represent
  a coordinated attack, that any host is compromised, or who is
  responsible - only that the stated detections share the stated
  evidence or host-proximity relationship.

---

## Risk Scoring / Security Finding Construction (Stage 12)

**Status: Implemented** — `backend/app/findings/` (`finding_model.py`,
`risk_scorer.py`, `finding_builder.py`)

Sits ABOVE Evidence Correlation, never inside it: consumes
`list[CorrelatedFinding]` (Stage 11's output) and produces
`list[Finding]` via `build_findings()` - a strict 1:1 mapping, never
re-grouping, re-correlating, or re-running detection. `Finding.finding_id`
reuses `CorrelatedFinding.finding_id` verbatim - no second identity
system.

- Purpose: turn a correlated observation into a stable, explainable
  security finding with a deterministic risk score, severity, and
  evidence-confidence tier - the contract a future API/UI should
  consume directly, never re-deriving risk itself.
- **`risk_score` is a DETERMINISTIC HEURISTIC PRIORITIZATION SCORE
  (0-100), explicitly NOT a probability** of compromise, malware, or
  attack success, not a statistical confidence value, and not any kind
  of ML output - stated in every generated `Finding.explanation` and
  in `risk_scorer.py`'s module docstring. It exists purely to help an
  analyst triage findings by relative observed-evidence strength.
- Formula (five bounded components, summed, then rounded and clamped
  to [0, 100] - every component individually exposed on
  `Finding.risk_score_breakdown` for full auditability):
  1. **`base_evidence_strength`** — the MAXIMUM (never summed) heuristic
     weight among the finding's distinct contributing detectors (see
     the per-detector table below). Firing the same detector multiple
     times, or having several detectors reference the identical
     underlying flow, never multiplies this term.
  2. **`supporting_evidence_bonus`** — capped bonus per ADDITIONAL
     DISTINCT `detector_id` beyond the first (default increment 8,
     cap 24 — up to 3 additional detectors' worth counted).
  3. **`correlation_bonus`** — a flat bonus (default 10), but ONLY for
     a genuine multi-detection correlation already established by
     Stage 11 - never for a singleton finding.
  4. **`scope_bonus`** — capped bonus per additional distinct host
     involved (default increment 5, cap 15).
  5. **`sustained_activity_bonus`** — a flat bonus (default 5) if the
     finding's observed span meets a minimum duration (default 60s) -
     a heuristic proxy for sustained vs. momentary behavior.
- Per-detector base strength table (`risk_scorer.DETECTOR_METADATA`,
  deliberately owned by this layer, not `DetectorMetadata` - see
  ADR-023): `dns_tunneling` 50, `brute_force` 50, `port_scan` 45,
  `beaconing` 45, `arp_spoofing` 45, `suspicious_outbound` **20**
  (deliberately the lowest - a direct carry-through of that detector's
  own explicit self-description as a weak, low-confidence triage
  signal). An unrecognized `detector_id` gets a documented default (30)
  and category "unknown" - never a fabricated guess.
- Severity (`score_to_severity()`, the ONE canonical mapping - no
  detector or other code assigns severity independently): **INFO**
  0-19, **LOW** 20-39, **MEDIUM** 40-59, **HIGH** 60-79, **CRITICAL**
  80-100. A plain heuristic division of the 0-100 scale, not
  empirically validated against real incident outcomes.
- Evidence confidence (`EvidenceConfidence` - answers "how direct and
  corroborated is the evidence", never "how likely is this malicious",
  and never HIGH merely because many detections exist): a singleton
  finding is at most **MEDIUM** (LOW if its sole detector's own base
  strength is itself low); a correlated finding is **HIGH** only when
  linked via direct evidence overlap (`shared_flow_evidence`/
  `shared_packet_evidence`), otherwise **MEDIUM** (linked only via the
  weaker `same_source_temporal_proximity` rule).
- Configuration (`RiskScoringConfig`, all overridable): the five
  formula constants above (`supporting_evidence_increment`/`_cap`,
  `correlation_bonus`, `scope_increment`/`_cap`,
  `sustained_activity_threshold_seconds`/`_bonus`) plus
  `default_base_strength`. Deliberately minimal - no per-severity
  threshold override exposed (the boundaries are a single canonical
  mapping, not meant to vary per run).
- Evidence preserved per finding: `detections` (every full, original
  `RawDetection` - never discarded), `correlation_reasons` (passed
  through from the source `CorrelatedFinding` unchanged),
  `detector_ids`/`affected_hosts`/`affected_flow_keys`/
  `evidence_packet_indices` (deduplicated unions across all member
  detections), `observed_at_range`, a generated `title` and
  `explanation` built only from real fields, and `limitations`
  (category-specific only, deduplicated - never generic boilerplate
  stamped on every finding regardless of relevance; see
  `risk_scorer.CATEGORY_LIMITATIONS`, one entry per detector category,
  reusing language already documented for that detector above).
- Determinism: `CorrelatedFinding`s already arrive from `correlate()`
  in deterministic order; `build_findings()` performs no re-sorting of
  the finding list itself, only deterministic sorting of values WITHIN
  each finding (hosts, flow keys, packet indices).
- Offline guarantee: no HTTP/DNS/external-service call anywhere in
  `app/findings/` - pure in-memory scoring over data already present.
- Future extensibility: the boundary is intentionally clean for a
  future external-intelligence enrichment layer (not implemented, not
  planned for any near stage) to annotate a `Finding` from the outside
  without this package needing to change.
- Test fixture reference: `backend/tests/test_findings.py` (36 tests) -
  unit tests of every pure `risk_scorer` function in isolation (exact
  boundary values for clamping, severity, and every bonus's cap), plus
  integration tests building `Finding`s through the real `correlate()`
  pipeline with synthetic `RawDetection` objects.
- What this layer does NOT prove: that any finding represents a
  confirmed attack, compromise, or malicious actor - only that the
  described evidence was observed and scored according to
  PacketSentry's stated, auditable heuristic model.

---

## End-to-End Offline Analysis Orchestration (Stage 13)

**Status: Implemented** — `backend/app/analysis/` (`analysis_model.py`,
`analyzer.py`)

Sits ABOVE every other layer - Risk Scoring/Findings (Stage 12),
Evidence Correlation (Stage 11), and all six detectors - as the single
application-level entry point: `analyze(path) -> AnalysisResult`. This
is orchestration only: no detection, correlation, or scoring logic is
implemented or duplicated here. A future REST API, CLI, or UI should
consume `AnalysisResult` directly and never need to import or call any
detector, `Correlator`, or `RiskScorer` itself.

- Pipeline executed, in order, reusing every existing layer's own
  public entry point unchanged: `validate_capture` ->
  `normalize_capture` -> `reconstruct_flows` -> `extract_flow_features`
  / `extract_host_features` / `extract_window_features` /
  `extract_arp_observations` -> `DetectionEngine.run()` (all 6
  detectors via `build_default_registry()`) -> `correlate()` ->
  `build_findings()`.
- `AnalysisStatus` has exactly two values: **SUCCESS** (the full
  pipeline ran to completion - `findings` may legitimately be empty;
  most captures are not attacks, and that is a normal, honest result)
  and **INVALID_INPUT** (the capture file itself failed ingestion
  validation - not found, unreadable, oversized, unsupported format,
  corrupted, or structurally empty - nothing downstream ran at all,
  and `AnalysisResult.ingestion_error` carries the specific reason).
  See ADR-024 for why no third "partial" state exists.
- Detector-level failures are non-fatal: `DetectionEngine`'s own
  existing per-detector exception isolation (one detector raising
  never prevents the other five from running or their results from
  being returned) is reused verbatim via `AnalysisResult.detector_errors`
  - never re-implemented, and its presence never changes `status` away
  from SUCCESS.
- `ProcessingStatistics` on every result: total/successfully-normalized/
  malformed-skipped packet counts, flow/ARP-observation/host/window
  counts, raw-detection/correlated-finding/finding counts - so a
  caller can distinguish "nothing suspicious happened in 50,000
  packets" from "something went wrong and almost nothing was
  processed", without guessing.
- Testability: split into `analyze(path)` (the public, file-based
  entry point - handles ingestion I/O and wraps `IngestionError` into
  a structured result) and `_analyze_normalized_results(normalized_results, ...)`
  (the file-independent core, everything from flow reconstruction
  onward). This preserves the same "test with synthetic objects,
  never a real capture file" property every other layer's tests
  already have.
- **Memory note, honestly documented**: unlike `normalize_capture`'s
  own single-pass streaming design, the orchestrator materializes the
  full `list[NormalizationResult]` once, because two independent
  downstream consumers each need a full pass over it - flow
  reconstruction and ARP observation extraction (ARP has no Flow
  representation - ADR-020). This is a real, stated memory-scaling
  limitation of this specific layer for very large captures, not a
  regression in the streaming-capable layers underneath it.
- Configuration: every parameter of the underlying layers remains
  fully pluggable through `analyze()`/`_analyze_normalized_results()` -
  `registry` (defaults to `build_default_registry()`, all six
  detectors), `detector_configs`, `correlation_config`, `risk_config`,
  `window_seconds`. No second configuration system was introduced.
- Offline guarantee: no HTTP/DNS/external-service call anywhere in
  `app/analysis/` - pure orchestration of already-offline layers.
- Test fixture reference: `backend/tests/test_analysis.py` (21 tests) -
  synthetic `Packet`/`NormalizationResult` objects driving the real
  detector/correlation/finding pipeline end to end, plus file-handling
  shell tests that don't require Scapy (e.g. a nonexistent file path).
- What this layer does NOT do: it does not add, remove, or alter any
  detection, correlation, or scoring behavior - a result produced
  through `analyze()` is byte-for-byte equivalent (aside from
  packet-level ingestion metadata) to manually wiring the same lower
  layers together by hand.