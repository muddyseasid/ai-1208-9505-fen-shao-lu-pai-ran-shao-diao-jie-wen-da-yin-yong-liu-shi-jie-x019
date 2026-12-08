from __future__ import annotations

import threading
import zlib

from grate_boiler_cite.boiler_audit_sqlite.service import BoilerAuditSqliteStore
from grate_boiler_cite.stream_resume_journal.contracts import (
    IngestDisposition,
    IngestOffsetDecision,
    ResumeContentConflictError,
    ResumeRangeGapError,
    ResumeRecoveryReport,
)


class StreamResumeJournal:
    """Offset-addressed durable byte journal with retry reconciliation and restart replay.

    Invariants:
      * journal segments are contiguous and never overlap;
      * a retried byte range that matches the journal is silently deduplicated;
      * the same offset carrying different bytes raises ``ResumeContentConflictError``;
      * offsets beyond the durable tail raise ``ResumeRangeGapError``.
    """

    def __init__(self, store: BoilerAuditSqliteStore) -> None:
        self._store = store
        self._lock = threading.RLock()

    def durable_offset(self, session_id: str) -> int:
        with self._lock:
            state = self._store.get_journal_state(session_id)
            return 0 if state is None else state.durable_bytes

    def ingest(
        self,
        session_id: str,
        byte_offset: int,
        payload: bytes,
    ) -> IngestOffsetDecision:
        """Reconcile and persist an offset-addressed chunk against the durable journal."""
        if byte_offset < 0:
            raise ValueError("byte_offset must be non-negative")
        with self._lock:
            state = self._store.get_journal_state(session_id)
            durable = 0 if state is None else state.durable_bytes

            if byte_offset > durable:
                raise ResumeRangeGapError(session_id, durable, byte_offset)

            if not payload:
                return IngestOffsetDecision(
                    disposition=IngestDisposition.NEW,
                    durable_offset_before=durable,
                    durable_offset_after=durable,
                    accepted_payload=b"",
                    skipped_prefix_bytes=0,
                )

            incoming_end = byte_offset + len(payload)
            if incoming_end <= durable:
                self._assert_matches(session_id, byte_offset, payload)
                return IngestOffsetDecision(
                    disposition=IngestDisposition.RETRY_DEDUPED,
                    durable_offset_before=durable,
                    durable_offset_after=durable,
                    accepted_payload=b"",
                    skipped_prefix_bytes=len(payload),
                )

            if byte_offset < durable:
                overlap_len = durable - byte_offset
                self._assert_matches(session_id, byte_offset, payload[:overlap_len])
                fresh = payload[overlap_len:]
                record = self._store.append_journal_chunk(
                    session_id=session_id,
                    byte_start=durable,
                    payload=fresh,
                )
                return IngestOffsetDecision(
                    disposition=IngestDisposition.RETRY_PARTIAL,
                    durable_offset_before=durable,
                    durable_offset_after=record.byte_end,
                    accepted_payload=fresh,
                    skipped_prefix_bytes=overlap_len,
                )

            record = self._store.append_journal_chunk(
                session_id=session_id,
                byte_start=byte_offset,
                payload=payload,
            )
            return IngestOffsetDecision(
                disposition=IngestDisposition.NEW,
                durable_offset_before=durable,
                durable_offset_after=record.byte_end,
                accepted_payload=payload,
                skipped_prefix_bytes=0,
            )

    def load_replay_bytes(self, session_id: str) -> tuple[bytes, int, int]:
        """Return the full durable byte stream plus chunk count and aggregate CRC32."""
        chunks = self._store.list_journal_chunks(session_id)
        payload = b"".join(chunk.payload for chunk in chunks)
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        return payload, len(chunks), crc

    def build_recovery_report(
        self,
        session_id: str,
        unit_id: str,
        *,
        rebuilt: bool,
    ) -> ResumeRecoveryReport:
        payload, chunk_count, crc = self.load_replay_bytes(session_id)
        return ResumeRecoveryReport(
            session_id=session_id,
            unit_id=unit_id,
            replayed_bytes=len(payload),
            replayed_chunks=chunk_count,
            crc32=crc,
            rebuilt=rebuilt,
        )

    def _assert_matches(self, session_id: str, offset: int, payload: bytes) -> None:
        view = self._store.journal_byte_at(session_id, offset, len(payload))
        if view is None or len(view) < len(payload):
            raise ResumeContentConflictError(
                session_id,
                offset,
                expected_crc32=None,
                actual_crc32=zlib.crc32(payload) & 0xFFFFFFFF,
            )
        view = view[: len(payload)]
        if view != payload:
            raise ResumeContentConflictError(
                session_id,
                offset,
                expected_crc32=zlib.crc32(view) & 0xFFFFFFFF,
                actual_crc32=zlib.crc32(payload) & 0xFFFFFFFF,
            )
