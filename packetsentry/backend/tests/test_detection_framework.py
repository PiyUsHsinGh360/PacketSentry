"""
Tests for the Stage 6 detection framework (app.detection).

All "detectors" in this file are mock/synthetic TEST FIXTURES that
exist only to exercise the framework's orchestration behavior - they
are not real security detectors and must never be mistaken for one.
Real detectors (port scan, DNS tunneling, etc.) are implemented in
later stages (7-10).
"""
from app.detection import (
    Detector,
    DetectorConfig,
    DetectorMetadata,
    DetectorRegistry,
    DetectionEngine,
    DuplicateDetectorError,
    FeatureSet,
    RawDetection,
)
from app.features.feature_model import FlowFeatures
from app.normalization.packet_model import NetworkProtocol, TransportProtocol


# --- test-only mock detectors -------------------------------------------------


class _AlwaysFiresDetector(Detector):
    """Test fixture: fires exactly one RawDetection per flow it sees."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="test.always_fires",
            display_name="Test: Always Fires",
            category="test_fixture",
            description="Fires once per flow - used only to test engine orchestration.",
            required_feature_scopes=["flow"],
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        return [
            RawDetection(
                detector_id=self.metadata.detector_id,
                observed_at=flow.start_time,
                affected_flow_keys=[flow.flow_key],
                observed_metrics={"total_packet_count": flow.total_packet_count},
                triggering_conditions={},
                explanation=f"Flow {flow.flow_key} observed.",
                evidence_packet_indices=[],
            )
            for flow in features.flow_features
        ]


class _NeverFiresDetector(Detector):
    """Test fixture: never returns any detections."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="test.never_fires",
            display_name="Test: Never Fires",
            category="test_fixture",
            description="Always returns an empty list.",
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        return []


class _AlwaysFailsDetector(Detector):
    """Test fixture: always raises, to exercise engine isolation."""

    @property
    def metadata(self) -> DetectorMetadata:
        return DetectorMetadata(
            detector_id="test.always_fails",
            display_name="Test: Always Fails",
            category="test_fixture",
            description="Always raises a RuntimeError.",
        )

    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        raise RuntimeError("synthetic failure for isolation testing")


def _flow(flow_key="k1", start_time=100.0, packets=3):
    return FlowFeatures(
        flow_key=flow_key,
        ip_version=NetworkProtocol.IPV4,
        transport_protocol=TransportProtocol.TCP,
        src_ip="192.168.1.10",
        dst_ip="10.0.0.20",
        src_port=50000,
        dst_port=443,
        start_time=start_time,
        end_time=start_time + 1.0,
        duration_seconds=1.0,
        total_packet_count=packets,
        total_byte_count=packets * 100,
        forward_packet_count=packets,
        reverse_packet_count=0,
        forward_byte_count=packets * 100,
        reverse_byte_count=0,
    )


# --- registry tests ------------------------------------------------------------


def test_registry_registers_a_detector():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    assert len(registry) == 1
    assert "test.always_fires" in registry


def test_registry_rejects_duplicate_detector_ids():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    try:
        registry.register(_AlwaysFiresDetector())
        assert False, "expected DuplicateDetectorError"
    except DuplicateDetectorError as exc:
        assert exc.detector_id == "test.always_fires"


def test_registry_preserves_deterministic_registration_order():
    registry = DetectorRegistry()
    registry.register(_NeverFiresDetector())
    registry.register(_AlwaysFiresDetector())
    registry.register(_AlwaysFailsDetector())

    ids = [d.metadata.detector_id for d in registry.list_detectors()]
    assert ids == ["test.never_fires", "test.always_fires", "test.always_fails"]


def test_registry_get_returns_none_for_unknown_id():
    registry = DetectorRegistry()
    assert registry.get("does.not.exist") is None


def test_detector_metadata_is_accessible():
    detector = _AlwaysFiresDetector()
    assert detector.metadata.detector_id == "test.always_fires"
    assert detector.metadata.display_name == "Test: Always Fires"
    assert detector.metadata.required_feature_scopes == ["flow"]


def test_two_registries_are_independent():
    """No shared global state between registry instances."""
    registry_a = DetectorRegistry()
    registry_b = DetectorRegistry()
    registry_a.register(_AlwaysFiresDetector())
    assert len(registry_a) == 1
    assert len(registry_b) == 0


# --- engine tests ----------------------------------------------------------


def test_engine_runs_enabled_detector_and_returns_detections():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    engine = DetectionEngine(registry)

    result = engine.run(FeatureSet(flow_features=[_flow(), _flow(flow_key="k2")]))

    assert len(result.detections) == 2
    assert result.detections[0].detector_id == "test.always_fires"
    assert result.errors == []


def test_engine_skips_disabled_detector():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    configs = {"test.always_fires": DetectorConfig(enabled=False)}
    engine = DetectionEngine(registry, configs=configs)

    result = engine.run(FeatureSet(flow_features=[_flow()]))

    assert result.detections == []
    assert result.errors == []


def test_engine_runs_multiple_detectors_independently():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    registry.register(_NeverFiresDetector())
    engine = DetectionEngine(registry)

    result = engine.run(FeatureSet(flow_features=[_flow()]))

    detector_ids = {d.detector_id for d in result.detections}
    assert detector_ids == {"test.always_fires"}
    assert len(result.detections) == 1


def test_engine_isolates_a_failing_detector_without_losing_other_results():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    registry.register(_AlwaysFailsDetector())
    engine = DetectionEngine(registry)

    result = engine.run(FeatureSet(flow_features=[_flow()]))

    assert len(result.detections) == 1
    assert result.detections[0].detector_id == "test.always_fires"
    assert len(result.errors) == 1
    assert result.errors[0].detector_id == "test.always_fails"
    assert result.errors[0].error_type == "RuntimeError"
    assert "synthetic failure" in result.errors[0].message


def test_engine_with_empty_feature_input_produces_no_detections_or_errors():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    registry.register(_AlwaysFailsDetector())
    engine = DetectionEngine(registry)

    result = engine.run(FeatureSet())

    assert result.detections == []  # _AlwaysFiresDetector iterates zero flows
    assert len(result.errors) == 1  # _AlwaysFailsDetector still raises regardless of input


def test_engine_run_is_deterministic_for_identical_input():
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    engine = DetectionEngine(registry)

    features = FeatureSet(flow_features=[_flow(), _flow(flow_key="k2")])
    result_a = engine.run(features)
    result_b = engine.run(features)

    assert [d.model_dump() for d in result_a.detections] == [
        d.model_dump() for d in result_b.detections
    ]


def test_engine_missing_config_defaults_to_enabled():
    """A detector with no explicit config entry still runs (default DetectorConfig().enabled == True)."""
    registry = DetectorRegistry()
    registry.register(_AlwaysFiresDetector())
    engine = DetectionEngine(registry)  # no configs dict passed at all

    result = engine.run(FeatureSet(flow_features=[_flow()]))
    assert len(result.detections) == 1


def test_raw_detection_preserves_evidence_fields():
    detection = RawDetection(
        detector_id="test.always_fires",
        observed_at=100.0,
        affected_flow_keys=["k1"],
        affected_hosts=["192.168.1.10"],
        observed_metrics={"unique_destination_ports": 34},
        triggering_conditions={"unique_ports_threshold": 20},
        explanation="Source contacted 34 unique destination ports.",
        evidence_packet_indices=[1, 5, 9],
        confidence=0.8,
    )
    assert detection.observed_metrics["unique_destination_ports"] == 34
    assert detection.triggering_conditions["unique_ports_threshold"] == 20
    assert detection.evidence_packet_indices == [1, 5, 9]
    assert detection.confidence == 0.8


def test_raw_detection_confidence_defaults_to_none_not_fabricated():
    detection = RawDetection(
        detector_id="test.always_fires",
        explanation="Example.",
    )
    assert detection.confidence is None


def test_detector_config_parameters_default_to_empty_dict():
    config = DetectorConfig()
    assert config.enabled is True
    assert config.parameters == {}


def test_feature_set_defaults_to_empty_collections():
    features = FeatureSet()
    assert features.flow_features == []
    assert features.host_features == {}
    assert features.window_features == []
