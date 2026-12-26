"""
Tests for app.detection.detectors.dns_tunneling.DnsTunnelingDetector.

Uses synthetic FlowFeatures/FeatureSet - never real PCAPs, never
Scapy, never real/live DNS data.

Query-name fixtures are deliberately constructed so each of the four
signals (long / high-entropy / high-volume / high-uniqueness) can be
turned on or off independently and unambiguously:

- `_encoded_label()` produces long, high-Shannon-entropy strings via a
  deterministic LCG-style mix over a 36-character alphabet (never
  Python's `random` module - tests must be reproducible). Spread
  across 50 characters this reliably exceeds the detector's default
  entropy threshold (verified below in
  test_encoded_label_exceeds_entropy_threshold, and independently by
  hand: see that test's docstring for the worked calculation).
- `_low_signal_name()` produces short, LOW-entropy strings by
  repeating a single character ('a') 20 times before a short suffix -
  a long run of one repeated character keeps Shannon entropy low
  regardless of what a short suffix contains, avoiding the
  short-string entropy noise that ordinary short realistic hostnames
  (e.g. "host0.example") can exhibit (verified below in
  test_low_signal_name_is_below_entropy_threshold).
"""
import math

from app.detection import DetectionEngine, DetectorConfig, DetectorRegistry, FeatureSet
from app.detection.detectors.dns_tunneling import (
    ENTROPY_THRESHOLD_DEFAULT,
    ENTROPY_THRESHOLD_KEY,
    QUERY_COUNT_THRESHOLD_KEY,
    REQUIRED_SIGNAL_COUNT_KEY,
    SUSPICIOUS_QUERY_LENGTH_THRESHOLD_DEFAULT,
    SUSPICIOUS_QUERY_LENGTH_THRESHOLD_KEY,
    UNIQUE_QUERY_RATIO_THRESHOLD_KEY,
    DnsTunnelingDetector,
)
from app.features.feature_model import FlowFeatures
from app.features.text_features import shannon_entropy
from app.normalization.packet_model import NetworkProtocol, TransportProtocol

CLIENT = "192.168.1.50"
RESOLVER = "8.8.8.8"

_ENCODED_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


def _encoded_label(seed: int, length: int = 50) -> str:
    """Deterministic, high-Shannon-entropy label derived from `seed`
    via a simple LCG-style mix - NOT real randomness, but spreads
    pseudo-uniformly across a 36-symbol alphabet, similar to
    base32/base36-encoded data."""
    chars = []
    x = (seed * 2654435761 + 1) & 0xFFFFFFFF
    for _ in range(length):
        x = (x * 1103515245 + 12345) & 0xFFFFFFFF
        chars.append(_ENCODED_ALPHABET[x % len(_ENCODED_ALPHABET)])
    return "".join(chars)


def _low_signal_name(i, parent="ordinary.example"):
    """Short, low-entropy, varying (unique per `i`) query name - the
    dominant 20-character run of 'a' keeps entropy low regardless of
    the numeric suffix, and total length stays well under the default
    45-character threshold."""
    return f"{'a' * 20}{i}.{parent}"


# --- independent verification of the entropy fixtures themselves ---
# (these are not detector tests - they confirm the *inputs* used below
# behave as claimed, so a detector test failure can never be blamed on
# an ambiguous fixture)


def test_encoded_label_exceeds_entropy_threshold():
    # Worked check: 50 characters drawn near-uniformly from a 36-symbol
    # alphabet has a theoretical ceiling of log2(36) = 5.17 bits/char;
    # even generous skew in a deterministic LCG mix over 50 samples
    # keeps this comfortably above the 3.5 bits/char default threshold.
    for seed in range(5):
        entropy = shannon_entropy(_encoded_label(seed))
        assert entropy >= ENTROPY_THRESHOLD_DEFAULT, (seed, entropy)
        assert entropy <= math.log2(len(_ENCODED_ALPHABET)) + 1e-9


def test_encoded_label_exceeds_length_threshold():
    for seed in range(5):
        name = f"{_encoded_label(seed)}.evil.example"
        assert len(name) >= SUSPICIOUS_QUERY_LENGTH_THRESHOLD_DEFAULT


def test_low_signal_name_is_below_entropy_threshold():
    # Worked check: with 20 identical 'a' characters dominating a
    # ~28-30 character string, p('a') >= 0.65, whose own term alone is
    # small (p*log2(1/p) <= ~0.53 bits at that probability), and the
    # remaining probability mass is split across only a handful of
    # distinct suffix characters - nowhere near enough symbols or
    # spread to approach 3.5 bits/char.
    for i in range(5):
        entropy = shannon_entropy(_low_signal_name(i))
        assert entropy < ENTROPY_THRESHOLD_DEFAULT, (i, entropy)


def test_low_signal_name_is_below_length_threshold():
    for i in range(5):
        assert len(_low_signal_name(i)) < SUSPICIOUS_QUERY_LENGTH_THRESHOLD_DEFAULT


# --- fixtures used by the detector tests below ---


def _dns_flow(src_ip, dst_ip, query_names, start=100.0, index=0):
    port = 40000 + index
    return FlowFeatures(
        flow_key=f"IPV4|UDP|{src_ip}:{port}|{dst_ip}:53|{start}|{index}",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.UDP,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=port,
        dst_port=53,
        start_time=start,
        end_time=start + 0.05,
        duration_seconds=0.05,
        total_packet_count=len(query_names) * 2,
        total_byte_count=len(query_names) * 150,
        forward_packet_count=len(query_names),
        reverse_packet_count=len(query_names),
        forward_byte_count=len(query_names) * 75,
        reverse_byte_count=len(query_names) * 75,
        dns_query_names=list(query_names),
    )


def _tcp_flow(src_ip, dst_ip, dst_port=443, start=100.0):
    """A non-DNS flow, to confirm it's ignored entirely."""
    return FlowFeatures(
        flow_key=f"IPV4|TCP|{src_ip}:40000|{dst_ip}:{dst_port}|{start}",
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.TCP,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=40000,
        dst_port=dst_port,
        start_time=start,
        end_time=start + 0.5,
        duration_seconds=0.5,
        total_packet_count=4,
        total_byte_count=400,
        forward_packet_count=2,
        reverse_packet_count=2,
        forward_byte_count=200,
        reverse_byte_count=200,
    )


def _unique_tunneling_burst(count, parent="evil.example", start=100.0):
    """All four signals independently true once count is large enough:
    long, high-entropy, AND high-uniqueness (every label is distinct)."""
    return [
        _dns_flow(CLIENT, RESOLVER, [f"{_encoded_label(i)}.{parent}"], start=start + i * 0.1, index=i)
        for i in range(count)
    ]


def _repeated_tunneling_burst(count, seed=1, parent="evil.example", start=100.0):
    """Long + high-entropy, but the SAME label repeated every time, so
    uniqueness stays low regardless of count - isolates the volume
    signal from the uniqueness signal for threshold-boundary tests."""
    label = f"{_encoded_label(seed)}.{parent}"
    return [_dns_flow(CLIENT, RESOLVER, [label], start=start + i * 0.1, index=i) for i in range(count)]


def _low_signal_burst(count, parent="ordinary.example", start=100.0, vary=True):
    """Short, low-entropy names - long_queries and high_entropy both
    false regardless of count. `vary=True` makes each name distinct
    (uniqueness true); `vary=False` repeats one fixed name (uniqueness
    false)."""
    if vary:
        names = [[_low_signal_name(i, parent)] for i in range(count)]
    else:
        fixed = _low_signal_name(0, parent)
        names = [[fixed] for _ in range(count)]
    return [_dns_flow(CLIENT, RESOLVER, n, start=start + i * 0.1, index=i) for i, n in enumerate(names)]


def _run(flows, config_params=None):
    detector = DnsTunnelingDetector()
    config = DetectorConfig(parameters=config_params or {})
    return detector.detect(FeatureSet(flow_features=flows), config)


# 1. Empty feature input -> no detection
def test_no_traffic_produces_no_detection():
    assert _run([]) == []


# 2. Normal DNS traffic -> no detection
def test_ordinary_dns_traffic_does_not_trigger():
    flows = [
        _dns_flow(CLIENT, RESOLVER, ["www.example.com"], start=100.0, index=0),
        _dns_flow(CLIENT, RESOLVER, ["mail.example.com"], start=105.0, index=1),
        _dns_flow(CLIENT, RESOLVER, ["www.example.com"], start=140.0, index=2),
    ]
    assert _run(flows) == []  # below the minimum evaluable query count (5) regardless


# 3. Single long, high-entropy query -> no detection (below minimum evaluable volume)
def test_single_long_high_entropy_query_does_not_trigger():
    flows = [_dns_flow(CLIENT, RESOLVER, [f"{_encoded_label(1)}.evil.example"], start=100.0, index=0)]
    assert _run(flows) == []


# 4. High entropy alone (very small sample) -> no detection
def test_high_entropy_alone_with_low_volume_does_not_trigger():
    flows = _unique_tunneling_burst(2)
    assert _run(flows) == []  # below the minimum evaluable query count (5)


# 5. High volume alone (repeated, short, low-entropy names) -> no detection
def test_high_volume_of_ordinary_repeated_queries_does_not_trigger():
    flows = _low_signal_burst(40, vary=False)
    detections = _run(flows)
    assert detections == []  # only the volume signal is present (1 of 4)


# 6. Long + high entropy, below the minimum evaluable volume -> no detection
def test_long_and_high_entropy_below_minimum_volume_does_not_trigger():
    flows = _unique_tunneling_burst(4)  # below _MIN_EVALUABLE_QUERY_COUNT (5)
    assert _run(flows) == []


# 7. Long + high entropy + sustained volume -> detection
def test_long_high_entropy_sustained_volume_triggers():
    flows = _unique_tunneling_burst(40)
    detections = _run(flows)
    assert len(detections) == 1
    metrics = detections[0].observed_metrics
    assert metrics["query_count"] == 40
    assert "long_queries" in metrics["triggered_signals"]
    assert "high_entropy" in metrics["triggered_signals"]
    assert "high_query_volume" in metrics["triggered_signals"]
    assert "high_query_uniqueness" in metrics["triggered_signals"]


# 8. Repeated unique subdomains -> detection when conditions satisfied
def test_many_unique_subdomains_trigger_detection():
    flows = _unique_tunneling_burst(35, parent="tunnel.example")
    detections = _run(flows)
    assert len(detections) == 1
    assert detections[0].observed_metrics["unique_query_count"] == 35
    assert detections[0].observed_metrics["uniqueness_ratio"] == 1.0


# 9. Legitimate CDN-like traffic (a small rotating set of ordinary, short,
#    low-entropy hostnames, high volume) -> no obvious false positive
def test_cdn_like_traffic_does_not_trigger():
    cdn_hosts = [_low_signal_name(k, "cdn-provider.example") for k in range(3)]
    flows = [
        _dns_flow(CLIENT, RESOLVER, [cdn_hosts[i % len(cdn_hosts)]], start=100.0 + i, index=i)
        for i in range(50)
    ]
    assert _run(flows) == []  # only the volume signal is present (uniqueness ratio 3/50)


# 10. Cloud-like generated hostname, queried only a couple of times -> no
#     obvious false positive
def test_cloud_like_generated_hostname_does_not_trigger():
    name = "ec2-54-234-100-12.compute-1.amazonaws.example"
    flows = [
        _dns_flow(CLIENT, RESOLVER, [name], start=100.0, index=0),
        _dns_flow(CLIENT, RESOLVER, [name], start=140.0, index=1),
    ]
    assert _run(flows) == []  # below the minimum evaluable query count (5)


# 11/12/13. Threshold boundary behavior (query-count/volume threshold),
# isolated from the uniqueness signal via a repeated (non-unique) burst.
def test_query_count_one_below_threshold_does_not_trigger():
    flows = _repeated_tunneling_burst(29)  # default volume threshold is 30
    assert _run(flows) == []  # only long+entropy present (2 of 4)


def test_query_count_exactly_at_threshold_triggers():
    flows = _repeated_tunneling_burst(30)
    detections = _run(flows)
    assert len(detections) == 1
    assert "high_query_volume" in detections[0].observed_metrics["triggered_signals"]
    assert "high_query_uniqueness" not in detections[0].observed_metrics["triggered_signals"]


def test_query_count_one_above_threshold_triggers():
    flows = _repeated_tunneling_burst(31)
    assert len(_run(flows)) == 1


# 14. Configuration override changes behavior predictably
def test_configuration_override_changes_volume_threshold_behavior():
    flows = _repeated_tunneling_burst(20)
    # Default threshold (30) -> only long+entropy present -> no detection
    assert _run(flows) == []
    # Lowered threshold -> volume signal joins them -> detection fires
    detections = _run(flows, config_params={QUERY_COUNT_THRESHOLD_KEY: 10})
    assert len(detections) == 1
    assert detections[0].triggering_conditions[QUERY_COUNT_THRESHOLD_KEY] == 10


def test_required_signal_count_override_changes_behavior():
    # High volume + high uniqueness only (short, low-entropy, varying names) -
    # 2 signals, under the default requirement of 3.
    flows = _low_signal_burst(40, vary=True)
    assert _run(flows) == []
    detections = _run(flows, config_params={REQUIRED_SIGNAL_COUNT_KEY: 2})
    assert len(detections) == 1


def test_entropy_threshold_override_changes_behavior():
    # Long + repeated (not unique) + high volume, but the entropy
    # threshold raised so high it cannot be met - only long+volume
    # (2 of 4) remain -> no detection.
    flows = _repeated_tunneling_burst(35)
    detections = _run(flows, config_params={ENTROPY_THRESHOLD_KEY: 999.0})
    assert detections == []


def test_query_length_threshold_override_changes_behavior():
    flows = _unique_tunneling_burst(35)
    baseline = _run(flows)
    assert len(baseline) == 1
    assert "long_queries" in baseline[0].observed_metrics["triggered_signals"]
    raised = _run(flows, config_params={SUSPICIOUS_QUERY_LENGTH_THRESHOLD_KEY: 10_000})
    # long_queries removed; entropy+volume+uniqueness (3) can still be enough.
    if raised:
        assert "long_queries" not in raised[0].observed_metrics["triggered_signals"]


def test_uniqueness_threshold_override_changes_behavior():
    # Long + high-entropy + repeated (not unique), below the volume
    # threshold -> only 2 signals baseline -> no detection.
    flows = _repeated_tunneling_burst(20)
    assert _run(flows) == []
    # Lowering the uniqueness bar to 0.0 makes it trivially satisfied.
    detections = _run(flows, config_params={UNIQUE_QUERY_RATIO_THRESHOLD_KEY: 0.0})
    assert len(detections) == 1
    assert "high_query_uniqueness" in detections[0].observed_metrics["triggered_signals"]


# 15. Multiple source hosts remain separate
def test_multiple_source_hosts_are_separated():
    flows_a = _unique_tunneling_burst(35, parent="evil.example", start=100.0)
    flows_b = [
        _dns_flow(
            "192.168.1.99",
            RESOLVER,
            [f"{_encoded_label(i + 1000)}.evil.example"],
            start=100.0 + i,
            index=1000 + i,
        )
        for i in range(35)
    ]
    detections = _run(flows_a + flows_b)
    assert len(detections) == 2
    sources = {d.affected_hosts[0] for d in detections}
    assert sources == {CLIENT, "192.168.1.99"}


# 16. Multiple parent domains remain appropriately grouped/separated
def test_multiple_parent_domains_are_separated():
    flows_a = _unique_tunneling_burst(35, parent="evil-one.example", start=100.0)
    flows_b = [
        _dns_flow(
            CLIENT,
            RESOLVER,
            [f"{_encoded_label(i + 2000)}.evil-two.example"],
            start=100.0 + i,
            index=2000 + i,
        )
        for i in range(35)
    ]
    detections = _run(flows_a + flows_b)
    parent_domains = {d.observed_metrics["parent_domain"] for d in detections}
    assert parent_domains == {"evil-one.example", "evil-two.example"}
    assert len(detections) == 2


# 17. Supporting flow references preserved
def test_affected_flow_keys_are_preserved():
    flows = _unique_tunneling_burst(35)
    detections = _run(flows)
    assert set(detections[0].affected_flow_keys) == {f.flow_key for f in flows}


# 18. Explanation contains actual observed measurements
def test_explanation_contains_observed_values():
    flows = _unique_tunneling_burst(35)
    explanation = _run(flows)[0].explanation
    assert CLIENT in explanation
    assert "35" in explanation
    assert "possible" in explanation.lower()


# 19. Triggered signals are explicit
def test_triggered_signals_are_explicit_and_nonempty():
    flows = _unique_tunneling_burst(35)
    metrics = _run(flows)[0].observed_metrics
    assert isinstance(metrics["triggered_signals"], list)
    assert len(metrics["triggered_signals"]) >= 3


# 20. No fabricated confidence
def test_detection_does_not_fabricate_confidence():
    flows = _unique_tunneling_burst(35)
    assert _run(flows)[0].confidence is None


# No fabricated severity (Stage 8 must not implement final severity)
def test_detection_does_not_fabricate_severity():
    flows = _unique_tunneling_burst(35)
    detection = _run(flows)[0]
    assert not hasattr(detection, "severity")


# 21. Packet references honestly empty
def test_evidence_packet_indices_is_empty_not_fabricated():
    flows = _unique_tunneling_burst(35)
    assert _run(flows)[0].evidence_packet_indices == []


# 22. Registry integration
def test_registers_with_detector_registry():
    registry = DetectorRegistry()
    registry.register(DnsTunnelingDetector())
    assert "dns_tunneling" in registry
    assert registry.get("dns_tunneling").metadata.category == "dns_behavior"


# 23. DetectionEngine integration
def test_detection_engine_executes_dns_tunneling_detector():
    registry = DetectorRegistry()
    registry.register(DnsTunnelingDetector())
    engine = DetectionEngine(registry)

    flows = _unique_tunneling_burst(35)
    result = engine.run(FeatureSet(flow_features=flows))

    assert len(result.detections) == 1
    assert result.detections[0].detector_id == "dns_tunneling"
    assert result.errors == []


def test_detector_can_be_disabled_via_engine():
    registry = DetectorRegistry()
    registry.register(DnsTunnelingDetector())
    configs = {"dns_tunneling": DetectorConfig(enabled=False)}
    engine = DetectionEngine(registry, configs=configs)

    flows = _unique_tunneling_burst(35)
    result = engine.run(FeatureSet(flow_features=flows))

    assert result.detections == []


# 24. Duplicate/sustained queries do not create duplicate detections
def test_scan_pattern_produces_one_detection_not_one_per_query():
    flows = _unique_tunneling_burst(50)
    detections = _run(flows)
    assert len(detections) == 1  # not 50


# 25. Deterministic output
def test_detection_output_is_deterministic():
    flows = _unique_tunneling_burst(35)
    result_a = _run(flows)
    result_b = _run(flows)
    assert [d.model_dump() for d in result_a] == [d.model_dump() for d in result_b]


# 26. Missing/partial feature data handled safely
def test_empty_feature_set_is_safe():
    assert _run([]) == []


def test_non_dns_flows_are_ignored_entirely():
    flows = [_tcp_flow(CLIENT, RESOLVER, start=100.0 + i) for i in range(40)]
    assert _run(flows) == []


def test_flows_with_empty_dns_query_names_are_ignored():
    flows = [_dns_flow(CLIENT, RESOLVER, [], start=100.0 + i, index=i) for i in range(10)]
    assert _run(flows) == []


def test_mixed_dns_and_non_dns_traffic_only_evaluates_dns():
    dns_flows = _unique_tunneling_burst(35)
    other_flows = [_tcp_flow(CLIENT, RESOLVER, start=100.0 + i) for i in range(10)]
    detections = _run(dns_flows + other_flows)
    assert len(detections) == 1


# Windowing: bursts separated far in time remain separate detections, not
# merged into a single combined count
def test_bursts_outside_shared_window_do_not_merge():
    burst_1 = _unique_tunneling_burst(20, parent="evil.example", start=100.0)
    burst_2 = [
        _dns_flow(
            CLIENT, RESOLVER, [f"{_encoded_label(i + 5000)}.evil.example"], start=5000.0 + i, index=1000 + i
        )
        for i in range(20)
    ]
    detections = _run(burst_1 + burst_2)
    assert len(detections) == 2
    counts = sorted(d.observed_metrics["query_count"] for d in detections)
    assert counts == [20, 20]


# IPv6 source hosts are handled the same as IPv4 (grouping is IP-agnostic)
def test_ipv6_source_host_is_handled():
    flows = [
        _dns_flow("2001:db8::1", RESOLVER, [f"{_encoded_label(i)}.evil.example"], start=100.0 + i, index=i)
        for i in range(35)
    ]
    detections = _run(flows)
    assert len(detections) == 1
    assert detections[0].affected_hosts[0] == "2001:db8::1"
