"""
Detection framework core contracts.

This module defines the SHAPE of detection - what a detector receives,
what it returns, and how it describes itself - not any actual security
logic. No real detector (port scan, DNS tunneling, beaconing, etc.)
lives here; those are later stages (7-10). Consumes the Stage 5
feature layer only, never Scapy, never raw Flow reconstruction
internals.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional

from pydantic import BaseModel

from app.features.feature_model import ArpObservation, FlowFeatures, HostFeatures, WindowFeatures


class FeatureSet(BaseModel):
    """
    The complete, read-only bundle of Stage 5 output a detector may
    consume. Just a container over the existing Flow/Host/Window/Arp
    feature models - does not re-derive or duplicate any of them.
    """

    flow_features: list[FlowFeatures] = []
    host_features: dict[str, HostFeatures] = {}
    window_features: list[WindowFeatures] = []
    # Stage 10: ARP is never modeled as a Flow (Stage 4 decision), so
    # this is populated directly from Packet data via
    # app.features.arp_features.extract_arp_observations - not derived
    # from flow_features. Empty for any capture with no ARP traffic.
    arp_observations: list[ArpObservation] = []


class DetectorMetadata(BaseModel):
    """
    Descriptive information about a detector, useful for a future UI,
    reports, and documentation - single source of truth per detector
    (a detector's `metadata` property), not duplicated elsewhere.

    `category` is the detector's own descriptive grouping (e.g.
    "network_scanning", "dns_behavior") - it is NOT a MITRE ATT&CK
    tactic/technique. ATT&CK mapping is an explicitly later layer.
    """

    detector_id: str
    display_name: str
    category: str
    description: str
    required_feature_scopes: list[str] = []  # e.g. ["flow"], ["host"], ["window"]


class DetectorConfig(BaseModel):
    """
    Per-detector runtime configuration. `parameters` is an empty dict
    by default - Stage 6 provides the mechanism only; it does not
    populate any real detector's actual thresholds (those don't exist
    yet - see docs/DETECTION_CATALOG.md).
    """

    enabled: bool = True
    parameters: dict[str, Any] = {}


class RawDetection(BaseModel):
    """
    Structured output of one detector firing once. This is NOT a
    scored, ATT&CK-mapped Finding - that's a later layer (Evidence
    Correlation -> Risk Scoring -> Findings). A RawDetection only
    describes what was observed and why it triggered, with enough
    structure to be explainable.

    `observed_at` is a timestamp from the CAPTURE data (e.g. a flow's
    start_time), never wall-clock "now" - PacketSentry analyzes
    offline captures, so there is no meaningful real-time moment to
    record.
    """

    detector_id: str
    observed_at: Optional[float] = None

    affected_flow_keys: list[str] = []
    affected_hosts: list[str] = []

    # Primitive, JSON-safe measured values and the configured
    # threshold(s)/conditions they were compared against - e.g.
    # observed_metrics={"unique_destination_ports": 34},
    # triggering_conditions={"unique_ports_threshold": 20}.
    observed_metrics: dict[str, Any] = {}
    triggering_conditions: dict[str, Any] = {}

    explanation: str

    evidence_packet_indices: list[int] = []

    # None unless a detector explicitly computes a confidence value
    # from its own evidence - Stage 6 never invents one.
    confidence: Optional[float] = None


class Detector(ABC):
    """
    Base contract every detector implements. Deterministic, testable,
    independent of Scapy/React/ATT&CK.
    """

    @property
    @abstractmethod
    def metadata(self) -> DetectorMetadata:
        """Static descriptive information about this detector."""

    @abstractmethod
    def detect(self, features: FeatureSet, config: DetectorConfig) -> list[RawDetection]:
        """
        Evaluate `features` and return zero or more RawDetection
        results. Must not raise for merely "nothing found" - return an
        empty list. Exceptions are reserved for genuine implementation
        errors, which the engine will isolate (see engine.py) but not
        silently hide.
        """