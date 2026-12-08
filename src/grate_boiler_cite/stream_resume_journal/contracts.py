from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class StreamResumeError(RuntimeError):
    """Base error for durable byte-journal resume operations."""


class ResumeRangeGapError(StreamResumeError):
    """Raised when an incoming chunk starts beyond the durable high-water mark."""

    def __init__(self, session_id: str, expected_offset: int, given_offset: int) -> None:
        self.session_id = session_id
        self.expected_offset = expected_offset
        self.given_offset = given_offset
        super().__init__(
            f"session '{session_id}' byte range gap: expected offset {expected_offset}, "
            f"got {given_offset}"
        )


class ResumeContentConflictError(StreamResumeError):
    """Raised when retried bytes differ from the durably recorded bytes at the same offset."""

    def __init__(
        self,
        session_id: str,
        offset: int,
        *,
        expected_crc32: int | None,
        actual_crc32: int,
    ) -> None:
        self.session_id = session_id
        self.offset = offset
        self.expected_crc32 = expected_crc32
        self.actual_crc32 = actual_crc32
        super().__init__(
            f"session '{session_id}' content conflict at byte offset {offset}: "
            f"replayed bytes (crc32={actual_crc32:#010x}) differ from durable journal"
        )


class IngestDisposition(str, Enum):
    NEW = "new"
    RETRY_DEDUPED = "retry_deduped"
    RETRY_PARTIAL = "retry_partial"


@dataclass(frozen=True)
class IngestOffsetDecision:
    """Result of reconciling an incoming offset-addressed chunk against the durable journal."""

    disposition: IngestDisposition
    durable_offset_before: int
    durable_offset_after: int
    accepted_payload: bytes
    skipped_prefix_bytes: int

    @property
    def fully_deduped(self) -> bool:
        return len(self.accepted_payload) == 0


@dataclass(frozen=True)
class ResumeRecoveryReport:
    session_id: str
    unit_id: str
    replayed_bytes: int
    replayed_chunks: int
    crc32: int
    rebuilt: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "session_id": self.session_id,
            "unit_id": self.unit_id,
            "replayed_bytes": self.replayed_bytes,
            "replayed_chunks": self.replayed_chunks,
            "crc32": self.crc32,
            "rebuilt": self.rebuilt,
        }
