"""
Streaming packet reader.

This is the ONLY module in the ingestion layer that imports Scapy.
Everything else in PacketSentry consumes `StreamedPacket` and
`PacketReader` - if the packet-parsing library ever needs to change,
this is the single file that has to change with it.

Uses scapy.utils.PcapReader (a streaming, one-packet-at-a-time reader)
rather than rdpcap(), which loads the entire capture into memory. This
keeps ingestion O(number of packets) in time and O(1) in memory
regardless of capture size.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Iterator

from scapy.utils import PcapReader as ScapyPcapReader

from app.ingestion.errors import IngestionError, IngestionErrorCode


@dataclass(frozen=True)
class StreamedPacket:
    """
    Minimal, library-agnostic view of one packet, exposing only what
    Stage 2 (capture metadata) needs. This is intentionally NOT the
    richer "Packet" domain model - that belongs to Stage 3
    (normalization) and will likely wrap or replace this.
    """

    timestamp: float
    length: int


class PacketReader:
    """
    Streams packets from a capture file one at a time.

    Usage:
        with PacketReader(path) as reader:
            for packet in reader:
                ...  # packet: StreamedPacket

    Wraps Scapy exceptions raised while opening or reading the file
    into IngestionError(CORRUPTED_CAPTURE) so callers never need to
    know Scapy's exception types.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._scapy_reader: ScapyPcapReader | None = None

    def __enter__(self) -> "PacketReader":
        try:
            self._scapy_reader = ScapyPcapReader(str(self._path))
        except Exception as exc:  # Scapy raises varied exception types here.
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{self._path.name}' could not be opened as a capture file.",
            ) from exc
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._scapy_reader is not None:
            self._scapy_reader.close()
            self._scapy_reader = None

    def __iter__(self) -> Iterator[StreamedPacket]:
        if self._scapy_reader is None:
            raise RuntimeError(
                "PacketReader must be used as a context manager: "
                "'with PacketReader(path) as reader: ...'"
            )

        try:
            for raw_packet in self._scapy_reader:
                yield StreamedPacket(
                    timestamp=float(raw_packet.time),
                    length=len(raw_packet),
                )
        except IngestionError:
            raise
        except Exception as exc:
            # A read failure partway through the stream (e.g. a
            # truncated capture) is still a corrupted capture from the
            # caller's point of view, not a Python-level crash.
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{self._path.name}' could not be fully read - the capture "
                "may be truncated or corrupted.",
            ) from exc

    def iter_raw(self):
        """
        Stream the underlying raw Scapy packet objects directly (not
        wrapped in StreamedPacket).

        This exists specifically for app/normalization/, the one other
        module allowed to touch Scapy objects directly, since it needs
        full packet/layer content that StreamedPacket deliberately
        doesn't carry. Everything else in PacketSentry should keep
        using the plain `for packet in reader:` (StreamedPacket) form.
        """
        if self._scapy_reader is None:
            raise RuntimeError(
                "PacketReader must be used as a context manager: "
                "'with PacketReader(path) as reader: ...'"
            )

        try:
            yield from self._scapy_reader
        except IngestionError:
            raise
        except Exception as exc:
            raise IngestionError(
                IngestionErrorCode.CORRUPTED_CAPTURE,
                f"'{self._path.name}' could not be fully read - the capture "
                "may be truncated or corrupted.",
            ) from exc
