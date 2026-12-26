"""
PacketSentry flow reconstruction layer.

Public surface:

    from app.flows import reconstruct_flows, Flow, Endpoint, TcpFlagSummary

Consumes app.normalization.NormalizationResult objects and produces
Flow objects (bidirectional network conversations). Never depends on
raw Scapy packets - only the canonical Packet model from
app.normalization.
"""
from app.flows.flow_model import Endpoint, Flow, TcpFlagSummary
from app.flows.flow_reconstructor import reconstruct_flows

__all__ = ["reconstruct_flows", "Flow", "Endpoint", "TcpFlagSummary"]
