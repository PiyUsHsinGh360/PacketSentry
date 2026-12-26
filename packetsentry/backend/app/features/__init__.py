"""
PacketSentry feature extraction layer.

Public surface:

    from app.features import (
        extract_flow_features, extract_host_features, extract_window_features,
        FlowFeatures, HostFeatures, WindowFeatures,
    )

Consumes app.flows.Flow objects only - never raw packets, never
Scapy. Describes observed network behavior; makes no detection
decisions, assigns no severity, and performs no MITRE ATT&CK mapping -
those belong to later stages.
"""
from app.features.feature_model import FlowFeatures, HostFeatures, WindowFeatures
from app.features.flow_features import extract_flow_features
from app.features.host_features import extract_host_features
from app.features.window_features import extract_window_features

__all__ = [
    "extract_flow_features",
    "extract_host_features",
    "extract_window_features",
    "FlowFeatures",
    "HostFeatures",
    "WindowFeatures",
]
