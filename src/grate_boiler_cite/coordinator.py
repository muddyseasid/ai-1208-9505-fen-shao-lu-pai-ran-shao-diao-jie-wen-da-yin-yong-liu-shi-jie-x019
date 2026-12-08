from __future__ import annotations

import json
import os
import random
import tempfile
import threading
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from grate_boiler_cite.advice_commit_arbiter import (
    AdviceCommitArbiter,
    ArbiterActionKind,
    ArbitratedDecision,
)
from grate_boiler_cite.boiler_audit_sqlite import (
    BoilerAuditSqliteStore,
    PolicySnapshot,
    SopDocumentRecord,
)
from grate_boiler_cite.bracket_cite_lexer import (
    BracketCiteLexer,
    LexerConfig,
    LexState,
)
from grate_boiler_cite.citation_answer_fsm import (
    CitationAnswerFsm,
    FsmConfig,
    FsmState,
    ParsedEvent,
)
from grate_boiler_cite.furnace_stream_hub import (
    BackpressureQuotaError,
    FurnaceStreamHub,
    IntakeChunkResult,
    SessionClosedError,
    SessionLifecycleState,
    StreamHubConfig,
    StreamSessionDescriptor,
)
from grate_boiler_cite.revoked_ref_quarantine import (
    QuarantineEntry,
    QuarantineReasonCode,
    RevokedRefQuarantineService,
)
from grate_boiler_cite.sop_revocation_guard import (
    SafetyBoundsConfig,
    SopRevocationGuard,
)
from grate_boiler_cite.stream_resume_journal import (
    ResumeContentConflictError,
    ResumeRangeGapError,
    StreamResumeJournal,
)


def default_data_dir() -> Path:
    env_dir = os.environ.get("DATA_DIR")
    if env_dir:
        return Path(env_dir)
    return Path(tempfile.gettempdir()) / "grate_boiler_cite"


def load_defaults_json() -> dict[str, Any]:
    candidate = Path(__file__).resolve().parents[2] / "config" / "defaults.json"
    if candidate.is_file():
        try:
            return json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
    return {}


@dataclass
class _PipelineState:
    lexer: BracketCiteLexer
    fsm: CitationAnswerFsm
    retain_events: bool = False
    canonical_events: list[dict[str, Any]] | None = None
    canonical_event_count: int = 0
    last_narrative_byte_end: int = -1
    last_narrative_char_end: int = -1
    replaying: bool = False


def _record_canonical(pipe: _PipelineState, events: list[ParsedEvent]) -> None:
    for ev in events:
        is_narr = ev.__class__.__name__ == "NarrativeDelta"
        if is_narr:
            contiguous = (
                pipe.last_narrative_byte_end == ev.byte_start
                and pipe.last_narrative_char_end == ev.char_start
            )
            if contiguous:
                if pipe.retain_events and pipe.canonical_events:
                    pipe.canonical_events[-1]["text"] += ev.text
                    pipe.canonical_events[-1]["byte_end"] = ev.byte_end
                    pipe.canonical_events[-1]["char_end"] = ev.char_end
            else:
                pipe.canonical_event_count += 1
                if pipe.retain_events and pipe.canonical_events is not None:
                    pipe.canonical_events.append(ev.to_dict())
            pipe.last_narrative_byte_end = ev.byte_end
            pipe.last_narrative_char_end = ev.char_end
        else:
            pipe.last_narrative_byte_end = -1
            pipe.last_narrative_char_end = -1
            pipe.canonical_event_count += 1
            if pipe.retain_events and pipe.canonical_events is not None:
                pipe.canonical_events.append(ev.to_dict())


class GrateBoilerCiteCoordinator:
    """End-to-end orchestrator wiring intake hub, UTF-8, lexer, FSM, guard, quarantine, arbiter, and SQLite."""

    def __init__(
        self,
        data_dir: str | Path | None = None,
        *,
        db_filename: str = "boiler_audit.sqlite3",
        hub_config: StreamHubConfig | None = None,
        lexer_config: LexerConfig | None = None,
        fsm_config: FsmConfig | None = None,
        safety_bounds: SafetyBoundsConfig | None = None,
    ) -> None:
        defaults = load_defaults_json()
        raw_hub = defaults.get("stream_hub", {})
        raw_parser = defaults.get("parser", {})
        raw_bounds = defaults.get("safety_bounds", {})
        raw_sops = defaults.get("default_sops")

        seed_sops = (
            tuple(SopDocumentRecord.from_dict(item) for item in raw_sops)
            if isinstance(raw_sops, list) and raw_sops
            else None
        )

        self._data_dir = Path(data_dir) if data_dir is not None else default_data_dir()
        self._data_dir.mkdir(parents=True, exist_ok=True)
        self._store = BoilerAuditSqliteStore(self._data_dir / db_filename, seed_sops=seed_sops)

        self._hub_config = hub_config or StreamHubConfig(
            max_session_buffer_bytes=int(raw_hub.get("max_session_buffer_bytes", 65536)),
            global_buffer_quota_bytes=int(raw_hub.get("global_buffer_quota_bytes", 1048576)),
            compact_threshold_bytes=int(raw_hub.get("compact_threshold_bytes", 8192)),
            max_active_sessions=int(raw_hub.get("max_active_sessions", 64)),
            strip_leading_bom=bool(raw_parser.get("strip_leading_bom", True)),
        )
        self._lexer_config = lexer_config or LexerConfig(
            max_nesting_depth=int(raw_parser.get("max_nesting_depth", 4)),
            max_frame_chars=int(raw_parser.get("max_frame_chars", 16384)),
        )
        self._fsm_config = fsm_config or FsmConfig(
            max_nesting_depth=int(raw_parser.get("max_nesting_depth", 4)),
            max_frame_chars=int(raw_parser.get("max_frame_chars", 16384)),
        )
        self._safety_bounds = safety_bounds or SafetyBoundsConfig.from_dict(raw_bounds)

        self._hub = FurnaceStreamHub(self._store, self._hub_config)
        self._guard = SopRevocationGuard(self._store, self._safety_bounds)
        self._quarantine = RevokedRefQuarantineService(self._store)
        self._arbiter = AdviceCommitArbiter(self._store, self._guard, self._quarantine)
        self._resume_journal = StreamResumeJournal(self._store)
        self._lock = threading.RLock()
        self._pipelines: dict[str, _PipelineState] = {}

    @property
    def resume_journal(self) -> StreamResumeJournal:
        return self._resume_journal

    @property
    def store(self) -> BoilerAuditSqliteStore:
        return self._store

    @property
    def hub(self) -> FurnaceStreamHub:
        return self._hub

    @property
    def guard(self) -> SopRevocationGuard:
        return self._guard

    @property
    def quarantine(self) -> RevokedRefQuarantineService:
        return self._quarantine

    @property
    def arbiter(self) -> AdviceCommitArbiter:
        return self._arbiter

    def open_session(
        self,
        unit_id: str,
        session_id: str | None = None,
        *,
        retain_events: bool = False,
    ) -> StreamSessionDescriptor:
        with self._lock:
            desc = self._hub.open_session(unit_id=unit_id, session_id=session_id)
            self._pipelines[desc.session_id] = _PipelineState(
                lexer=BracketCiteLexer(self._lexer_config),
                fsm=CitationAnswerFsm(self._fsm_config),
                retain_events=retain_events,
                canonical_events=[] if retain_events else None,
            )
            self._arbiter.register_session(desc.session_id, desc.unit_id, desc.bound_policy_version)
            self._store.update_checkpoint_resume(
                desc.session_id,
                total_bytes_ingested=0,
                durable_byte_offset=0,
            )
            return desc

    def resume_session(
        self,
        session_id: str,
        *,
        replay_chunk_bytes: int = 4096,
    ) -> dict[str, Any]:
        """Rebuild an in-memory session from its durable byte journal after a restart."""
        with self._lock:
            return self._recover_session_locked(session_id, replay_chunk_bytes)

    def feed_chunk(
        self,
        session_id: str,
        chunk: bytes | bytearray | memoryview,
        *,
        finalize: bool = False,
        stage_adjustments: bool = False,
        byte_offset: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if session_id not in self._pipelines:
                self._recover_session_locked(session_id)

            # Reject ingestion up-front for finalized/invalidated/closed sessions so a failed
            # send can never append bytes to the durable journal of a terminal session.
            desc = self._hub.get_session(session_id)
            if desc.state is not SessionLifecycleState.OPEN:
                raise SessionClosedError(
                    f"session '{session_id}' is in state '{desc.state.value}' and cannot accept new chunks"
                )

            raw = bytes(chunk)
            durable_before = self._resume_journal.durable_offset(session_id)
            if byte_offset is None:
                byte_offset = durable_before
            decision = self._resume_journal.ingest(session_id, byte_offset, raw)
            effective_bytes = decision.accepted_payload

            pipe = self._pipelines[session_id]
            quarantined_utf8: list[QuarantineEntry] = []
            try:
                intake = self._hub.ingest_chunk(session_id, effective_bytes)
            except BackpressureQuotaError as exc:
                desc = self._hub.get_session(session_id)
                self._quarantine_quarantine(
                    session_id=desc.session_id,
                    unit_id=desc.unit_id,
                    policy_version=desc.bound_policy_version,
                    reason_code=QuarantineReasonCode.BUFFER_QUOTA_EXCEEDED,
                    byte_start=desc.total_bytes_ingested,
                    byte_end=desc.total_bytes_ingested + len(effective_bytes),
                    char_start=desc.total_chars_assembled,
                    snippet=f"chunk_bytes={len(effective_bytes)}",
                    detail=str(exc),
                )
                raise

            self._store.update_checkpoint_resume(
                session_id,
                total_bytes_ingested=intake.total_bytes_ingested,
                durable_byte_offset=decision.durable_offset_after,
            )

            output = self._run_pipeline(
                pipe=pipe,
                intake=intake,
                finalize=finalize,
                stage_adjustments=stage_adjustments,
                anomalies_sink=quarantined_utf8,
            )
            self._sync_open_frame_policy_locked(session_id)
            output["resume"] = {
                "requested_byte_offset": byte_offset,
                "durable_byte_offset_before": decision.durable_offset_before,
                "durable_byte_offset": decision.durable_offset_after,
                "skipped_prefix_bytes": decision.skipped_prefix_bytes,
                "ingest_disposition": decision.disposition.value,
                "replayed": False,
            }
            return output

    def _run_pipeline(
        self,
        *,
        pipe: _PipelineState,
        intake: IntakeChunkResult,
        finalize: bool,
        stage_adjustments: bool,
        anomalies_sink: list[QuarantineEntry],
    ) -> dict[str, Any]:
        session_id = intake.session_id
        all_chars = list(intake.batch.chars)
        all_anomalies = list(intake.batch.anomalies)
        if finalize:
            fin_intake = self._hub.finalize_session(session_id)
            all_chars.extend(fin_intake.batch.chars)
            all_anomalies.extend(fin_intake.batch.anomalies)

        tokens = pipe.lexer.feed(all_chars)
        if finalize:
            tokens.extend(pipe.lexer.finalize())

        events = pipe.fsm.feed(tokens)
        if finalize:
            events.extend(pipe.fsm.finalize())
        _record_canonical(pipe, events)

        decisions: list[ArbitratedDecision] = []
        anomaly_idx = 0
        for event in events:
            ev_byte_end = getattr(event, "byte_end", 0)
            while anomaly_idx < len(all_anomalies) and all_anomalies[anomaly_idx].byte_end <= ev_byte_end:
                anomaly = all_anomalies[anomaly_idx]
                anomaly_idx += 1
                entry = self._quarantine_quarantine(
                    session_id=intake.session_id,
                    unit_id=intake.unit_id,
                    policy_version=intake.bound_policy_version,
                    reason_code=QuarantineReasonCode.INVALID_UTF8_SEQUENCE,
                    byte_start=anomaly.byte_start,
                    byte_end=anomaly.byte_end,
                    char_start=anomaly.char_offset,
                    snippet=f"0x{anomaly.raw_hex}",
                    detail=f"{anomaly.kind.value}: {anomaly.detail}",
                )
                if entry is not None:
                    anomalies_sink.append(entry)
            decisions.extend(
                self._arbiter.arbitrate_events(
                    session_id=intake.session_id,
                    unit_id=intake.unit_id,
                    bound_policy_version=intake.bound_policy_version,
                    events=(event,),
                    stage_adjustments=stage_adjustments,
                )
            )

        while anomaly_idx < len(all_anomalies):
            anomaly = all_anomalies[anomaly_idx]
            anomaly_idx += 1
            entry = self._quarantine_quarantine(
                session_id=intake.session_id,
                unit_id=intake.unit_id,
                policy_version=intake.bound_policy_version,
                reason_code=QuarantineReasonCode.INVALID_UTF8_SEQUENCE,
                byte_start=anomaly.byte_start,
                byte_end=anomaly.byte_end,
                char_start=anomaly.char_offset,
                snippet=f"0x{anomaly.raw_hex}",
                detail=f"{anomaly.kind.value}: {anomaly.detail}",
            )
            if entry is not None:
                anomalies_sink.append(entry)

        if finalize and not stage_adjustments:
            decisions.extend(self._arbiter.commit_staged(intake.session_id))

        return self._format_step_output(
            session_id=intake.session_id,
            decisions=decisions,
            utf8_quarantined=anomalies_sink,
            pipe=pipe,
        )

    def _recover_session_locked(
        self,
        session_id: str,
        replay_chunk_bytes: int = 4096,
    ) -> dict[str, Any]:
        checkpoint = self._store.get_checkpoint(session_id)
        if checkpoint is None:
            from grate_boiler_cite.furnace_stream_hub import SessionNotFoundError

            raise SessionNotFoundError(f"session '{session_id}' does not exist")
        unit_id = checkpoint.unit_id
        bound_policy_version = checkpoint.bound_policy_version
        # The durable open-frame override survives restarts; it is restored only if the
        # replayed parser still has an unclosed citation when replay completes.
        durable_open_frame_policy = checkpoint.open_frame_policy_version

        # Recreate the live hub slot without overwriting the durable policy binding.
        desc = self._hub.reopen_session(
            session_id=session_id,
            unit_id=unit_id,
            bound_policy_version=bound_policy_version,
        )
        pipe = _PipelineState(
            lexer=BracketCiteLexer(self._lexer_config),
            fsm=CitationAnswerFsm(self._fsm_config),
            retain_events=False,
            canonical_events=None,
            replaying=True,
        )
        self._pipelines[session_id] = pipe
        self._arbiter.register_session(session_id, unit_id, bound_policy_version)
        self._arbiter.reset_session_counters(session_id)
        self._quarantine.begin_replay(session_id)

        # Replay the FULL durable journal from byte zero through a fresh assembler so the
        # reconstructed byte/char coordinate system matches the original stream exactly.
        # Durable side effects (advice, quarantine) are suppressed by idempotency gates.
        payload, journal_chunks, crc = self._resume_journal.load_replay_bytes(session_id)
        step = max(1, int(replay_chunk_bytes))
        replay_quarantine: list[QuarantineEntry] = []
        if payload:
            for start in range(0, len(payload), step):
                intake = self._hub.replay_chunk(
                    session_id, payload[start : start + step]
                )
                self._run_pipeline(
                    pipe=pipe,
                    intake=intake,
                    finalize=False,
                    stage_adjustments=False,
                    anomalies_sink=replay_quarantine,
                )
        self._hub.sync_replay_counters(session_id)
        self._store.update_checkpoint_resume(
            session_id,
            total_bytes_ingested=len(payload),
            durable_byte_offset=len(payload),
        )
        self._quarantine.end_replay(session_id)
        pipe.replaying = False

        # Restore the durable open-frame policy override only when the replayed parser still
        # has an unclosed citation; otherwise the switch no longer has an open frame to govern.
        still_open_cite = (
            pipe.lexer.state is LexState.IN_CITE
            or pipe.fsm.state is FsmState.COLLECTING_CITE
        )
        if still_open_cite and durable_open_frame_policy is not None:
            self._arbiter.set_open_frame_policy_version(
                session_id, durable_open_frame_policy
            )
            self._store.set_open_frame_policy_version(
                session_id, durable_open_frame_policy
            )
        else:
            self._arbiter.set_open_frame_policy_version(session_id, None)
            self._store.set_open_frame_policy_version(session_id, None)

        summary = self._arbiter.get_session_summary(session_id)
        return {
            "session": desc.to_dict(),
            "replayed_bytes": len(payload),
            "replayed_journal_chunks": journal_chunks,
            "journal_crc32": crc,
            "durable_byte_offset": len(payload),
            "arbiter": None if summary is None else summary.to_dict(),
        }

    def _quarantine_quarantine(
        self,
        *,
        session_id: str,
        unit_id: str,
        policy_version: int,
        reason_code: QuarantineReasonCode,
        byte_start: int,
        byte_end: int,
        char_start: int,
        snippet: str,
        detail: str,
    ) -> QuarantineEntry | None:
        """Register a quarantine row; None means replay idempotency suppressed the side effect."""
        return self._quarantine.quarantine_fragment(
            session_id=session_id,
            unit_id=unit_id,
            policy_version=policy_version,
            reason_code=reason_code,
            byte_start=byte_start,
            byte_end=byte_end,
            char_start=char_start,
            snippet=snippet,
            detail=detail,
        )

    def _capture_open_frame_policy_locked(self, live_policy_version: int) -> None:
        """On a policy switch, pin the live version for sessions whose citation is still open.

        A citation that has not yet closed when the SOP catalog changes must be adjudicated
        under the current (new) policy version when its closing delimiter eventually arrives.
        """
        for sid, pipe in self._pipelines.items():
            in_cite = (
                pipe.lexer.state is LexState.IN_CITE
                or pipe.fsm.state is FsmState.COLLECTING_CITE
            )
            if in_cite and self._arbiter.get_open_frame_policy_version(sid) is None:
                self._arbiter.set_open_frame_policy_version(sid, live_policy_version)
                self._store.set_open_frame_policy_version(sid, live_policy_version)

    def _sync_open_frame_policy_locked(self, session_id: str) -> None:
        """Align the durable open-frame policy column with the arbiter and parser state."""
        pipe = self._pipelines.get(session_id)
        if pipe is None or pipe.replaying:
            return
        # A session that is stale-invalidated (or closed) in the durable checkpoint can no
        # longer mutate its open-frame pin; it must survive for a later reopen even if this
        # ingestion attempt fails before parsing.
        checkpoint = self._store.get_checkpoint(session_id)
        if checkpoint is not None and checkpoint.status != "open":
            return
        in_cite = (
            pipe.lexer.state is LexState.IN_CITE
            or pipe.fsm.state is FsmState.COLLECTING_CITE
        )
        arb_ver = self._arbiter.get_open_frame_policy_version(session_id)
        if not in_cite:
            # Frame closed: the arbiter already consumed the override; clear the durable pin.
            self._store.set_open_frame_policy_version(session_id, None)
            return
        # Frame still open: persist whichever override the arbiter holds (may stay None).
        self._store.set_open_frame_policy_version(session_id, arb_ver)

    def commit_staged(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            pipe = self._pipelines.get(session_id)
            if pipe is None:
                self._hub.get_session(session_id)
                pipe = _PipelineState(
                    lexer=BracketCiteLexer(self._lexer_config),
                    fsm=CitationAnswerFsm(self._fsm_config),
                    retain_events=False,
                    canonical_events=None,
                )
                self._pipelines[session_id] = pipe
            decisions = self._arbiter.commit_staged(session_id)
            return self._format_step_output(
                session_id=session_id,
                decisions=decisions,
                utf8_quarantined=[],
                pipe=pipe,
            )

    def revoke_sop(
        self,
        expected_version: int,
        doc_id: str,
        revision: str,
        reason: str,
    ) -> dict[str, Any]:
        with self._lock:
            snapshot = self._store.revoke_sop(expected_version, doc_id, revision, reason)
            # Pin the live version for open citations BEFORE invalidation resets parser state.
            self._capture_open_frame_policy_locked(snapshot.policy_version)
            stale_ids = self._hub.invalidate_stale_sessions(snapshot.policy_version)
            evicted: list[dict[str, Any]] = []
            for sid in list(self._pipelines):
                for dec in self._arbiter.invalidate_stale_session(sid, snapshot.policy_version):
                    evicted.append(dec.to_dict())
            return {
                "policy": snapshot.to_dict(),
                "invalidated_sessions": stale_ids,
                "evicted_adjustments": evicted,
            }

    def rollback_policy(
        self,
        expected_version: int,
        target_version: int,
        note: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            snapshot = self._store.rollback_policy(expected_version, target_version, note=note)
            # Pin the live version for open citations BEFORE invalidation resets parser state.
            self._capture_open_frame_policy_locked(snapshot.policy_version)
            stale_ids = self._hub.invalidate_stale_sessions(snapshot.policy_version)
            evicted: list[dict[str, Any]] = []
            for sid in list(self._pipelines):
                for dec in self._arbiter.invalidate_stale_session(sid, snapshot.policy_version):
                    evicted.append(dec.to_dict())
            return {
                "policy": snapshot.to_dict(),
                "invalidated_sessions": stale_ids,
                "evicted_adjustments": evicted,
            }

    def get_policy_snapshot(self, version: int | None = None) -> PolicySnapshot:
        return self._store.get_policy_snapshot(version)

    def health_summary(self) -> dict[str, Any]:
        mem = self._hub.memory_stats()
        return {
            "ok": True,
            "policy_version": self._store.get_current_policy_version(),
            "journal_mode": self._store.get_journal_mode(),
            "active_sessions": mem["active_sessions"],
            "global_buffered_bytes": mem["global_buffered_bytes"],
            "quarantine_total": self._quarantine.summarize().total_count,
        }

    def close(self) -> None:
        self._store.close()

    def _format_step_output(
        self,
        *,
        session_id: str,
        decisions: list[ArbitratedDecision],
        utf8_quarantined: list[QuarantineEntry],
        pipe: _PipelineState,
    ) -> dict[str, Any]:
        early_narrative = "".join(
            d.narrative_text
            for d in decisions
            if d.action is ArbiterActionKind.EARLY_EMIT_NARRATIVE
        )
        citations = [
            {"citation_key": d.citation_key, "active": d.citation_active, "detail": d.detail}
            for d in decisions
            if d.action is ArbiterActionKind.RECORD_CITATION
        ]
        committed = [
            d.advice.to_dict()
            for d in decisions
            if d.action is ArbiterActionKind.COMMIT_ADVICE and d.advice is not None
        ]
        deduplicated = [
            d.advice.to_dict()
            for d in decisions
            if d.action is ArbiterActionKind.DEDUPLICATED_ADVICE and d.advice is not None
        ]
        quarantined = [q.to_dict() for q in utf8_quarantined] + [
            d.quarantine.to_dict()
            for d in decisions
            if d.action is ArbiterActionKind.QUARANTINE_REJECTED and d.quarantine is not None
        ]
        desc = self._hub.get_session(session_id)
        arb = self._arbiter.get_session_summary(session_id)
        return {
            "ok": True,
            "session": desc.to_dict(),
            "arbiter": None if arb is None else arb.to_dict(),
            "early_narrative": early_narrative,
            "citations": citations,
            "committed_advice": committed,
            "deduplicated_advice": deduplicated,
            "quarantined": quarantined,
            "canonical_event_count": pipe.canonical_event_count,
        }


def run_split_equivalence(
    raw_stream: bytes,
    *,
    seed: int = 42,
    unit_id: str = "G1",
) -> dict[str, Any]:
    """Compare 1-byte, seeded random (1..17B), and whole-stream parsing for exact equivalence."""
    rng = random.Random(seed)
    random_chunks: list[bytes] = []
    pos = 0
    while pos < len(raw_stream):
        step = rng.randint(1, 17)
        random_chunks.append(raw_stream[pos : pos + step])
        pos += step

    modes: dict[str, list[bytes]] = {
        "single_byte": [raw_stream[i : i + 1] for i in range(len(raw_stream))],
        "random_chunks": random_chunks,
        "whole_stream": [raw_stream],
    }

    signatures: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="grate_eq_") as tmp:
        for mode_name, chunks in modes.items():
            coord = GrateBoilerCiteCoordinator(Path(tmp) / mode_name)
            try:
                sess = coord.open_session(
                    unit_id=unit_id,
                    session_id=f"eq-{mode_name}",
                    retain_events=True,
                )
                narrative_parts: list[str] = []
                for idx, chunk in enumerate(chunks):
                    res = coord.feed_chunk(
                        sess.session_id,
                        chunk,
                        finalize=(idx == len(chunks) - 1),
                    )
                    narrative_parts.append(res["early_narrative"])
                if not chunks:
                    coord.feed_chunk(sess.session_id, b"", finalize=True)
                pipe = coord._pipelines[sess.session_id]
                canonical = list(pipe.canonical_events or ())
                advice_sigs = [
                    {
                        "unit_id": a.unit_id,
                        "idempotency_key": a.idempotency_key,
                        "param": a.param,
                        "delta_pct": a.delta_pct,
                        "furnace_temp_c": a.furnace_temp_c,
                        "target_o2_pct": a.target_o2_pct,
                        "ref_cites": list(a.ref_cites),
                        "payload_hash": a.payload_hash,
                    }
                    for a in coord.store.list_committed_advice(unit_id=unit_id, limit=500)
                ]
                quarantine_sigs = [
                    {
                        "reason_code": q.reason_code.value,
                        "byte_start": q.byte_start,
                        "byte_end": q.byte_end,
                        "char_start": q.char_start,
                        "snippet": q.snippet,
                    }
                    for q in coord.quarantine.list_entries(session_id=sess.session_id, limit=500)
                ]
                signatures[mode_name] = {
                    "narrative": "".join(narrative_parts),
                    "canonical_events": canonical,
                    "advice": advice_sigs,
                    "quarantine": quarantine_sigs,
                }
            finally:
                coord.close()

    base = signatures["whole_stream"]
    single_eq = signatures["single_byte"] == base
    random_eq = signatures["random_chunks"] == base
    return {
        "equivalent": single_eq and random_eq,
        "single_byte_matches_whole": single_eq,
        "random_chunks_matches_whole": random_eq,
        "advice_count": len(base["advice"]),
        "quarantine_count": len(base["quarantine"]),
        "canonical_event_count": len(base["canonical_events"]),
    }


def run_demo_workflow(data_dir: str | Path | None = None) -> dict[str, Any]:
    """Run an end-to-end demonstration of streaming parse, revocation blocking, and stale-session guard."""
    base_dir = Path(data_dir) if data_dir is not None else default_data_dir()
    base_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="demo_", dir=str(base_dir)) as run_dir:
        coord = GrateBoilerCiteCoordinator(run_dir)
        try:
            sess_g1 = coord.open_session("G1", session_id="demo-g1")
            stream_g1 = (
                b"\xef\xbb\xbf"
                + (
                    "1号焚烧炉排当前炉膛中部温度912℃，烟气含氧量6.8%，料层分布均匀。"
                    "[[cite:SOP-GRATE-01#2026.03|4.2.1 炉膛850℃稳燃及一次风调节条款]]"
                    '<<adjust {"unit":"G1","param":"primary_air_damper","delta_pct":4.5,'
                    '"furnace_temp_c":"912.0","target_o2_pct":7.2,"grate_speed_hz":32.5,'
                    '"ref_cites":["SOP-GRATE-01#2026.03"],"idempotency_key":"demo-g1-001",'
                    '"remark":"维持炉温>>850℃稳燃线"}>>'
                    "补充核查旧规程引用："
                    "[[cite:SOP-GRATE-01#2024.11|旧版压风应急条款]]"
                    '<<adjust {"unit":"G1","param":"primary_air_damper","delta_pct":-10.0,'
                    '"furnace_temp_c":840.0,"target_o2_pct":5.0,'
                    '"ref_cites":["SOP-GRATE-01#2026.03","SOP-GRATE-01#2024.11"],'
                    '"idempotency_key":"demo-g1-revoked"}>>'
                ).encode("utf-8")
            )
            step1 = coord.feed_chunk(sess_g1.session_id, stream_g1[:73], finalize=False)
            step2 = coord.feed_chunk(sess_g1.session_id, stream_g1[73:], finalize=True)

            sess_g2 = coord.open_session("G2", session_id="demo-g2-stale")
            staged_payload = (
                '<<adjust {"unit":"G2","param":"secondary_air_damper","delta_pct":3.0,'
                '"furnace_temp_c":930.0,"target_o2_pct":7.5,'
                '"ref_cites":["SOP-GRATE-02#2026.02"],"idempotency_key":"demo-g2-stale-001"}>>'
            ).encode("utf-8")
            coord.feed_chunk(sess_g2.session_id, staged_payload, finalize=False, stage_adjustments=True)

            cur_ver = coord.store.get_current_policy_version()
            revoke_out = coord.revoke_sop(
                expected_version=cur_ver,
                doc_id="SOP-GRATE-02",
                revision="2026.02",
                reason="二燃室氧量控制规程升版替换",
            )
            eq_check = run_split_equivalence(stream_g1, seed=42, unit_id="G1")

            return {
                "ok": eq_check["equivalent"],
                "policy_version_after_revoke": revoke_out["policy"]["policy_version"],
                "g1_early_narrative_preview": (step1["early_narrative"] + step2["early_narrative"])[:80],
                "committed_advice": [a.to_dict() for a in coord.store.list_committed_advice()],
                "quarantine_summary": coord.quarantine.summarize().to_dict(),
                "stale_sessions_invalidated": revoke_out["invalidated_sessions"],
                "split_equivalence": eq_check,
            }
        finally:
            coord.close()


def run_benchmark(items: int = 600, data_dir: str | Path | None = None) -> dict[str, Any]:
    """Measure streaming throughput, P95 per-frame latency, and peak tracemalloc memory."""
    base_dir = Path(data_dir) if data_dir is not None else default_data_dir()
    base_dir.mkdir(parents=True, exist_ok=True)
    count = max(10, int(items))
    latencies_ms: list[float] = []
    total_bytes = 0

    tracemalloc.start()
    start_wall = time.perf_counter()
    try:
        with tempfile.TemporaryDirectory(prefix="bench_", dir=str(base_dir)) as run_dir:
            coord = GrateBoilerCiteCoordinator(run_dir)
            try:
                sess = coord.open_session("G1", session_id="bench-g1")
                for idx in range(count):
                    frame_text = (
                        f"炉排第{idx}段料层厚度稳定，烟气氧量良好。"
                        f"[[cite:SOP-GRATE-01#2026.03|4.2.{idx % 9 + 1} 燃烧控制]]"
                        f'<<adjust {{"unit":"G1","param":"primary_air_damper","delta_pct":{(idx % 7) - 3},'
                        f'"furnace_temp_c":{900 + (idx % 45)},"target_o2_pct":{6.5 + (idx % 4) * 0.4:.1f},'
                        f'"grate_speed_hz":30.0,"ref_cites":["SOP-GRATE-01#2026.03"],'
                        f'"idempotency_key":"bench-k-{idx}"}}>>'
                    ).encode("utf-8")
                    total_bytes += len(frame_text)
                    t0 = time.perf_counter()
                    coord.feed_chunk(sess.session_id, frame_text, finalize=(idx == count - 1))
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                committed = len(coord.store.list_committed_advice(unit_id="G1", limit=count + 10))
                quarantined = coord.quarantine.summarize().total_count
            finally:
                coord.close()
        elapsed_s = max(time.perf_counter() - start_wall, 1e-6)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    latencies_ms.sort()
    p95_idx = min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95))
    return {
        "ok": committed == count and quarantined == 0,
        "items": count,
        "committed_advice": committed,
        "quarantined": quarantined,
        "total_bytes": total_bytes,
        "elapsed_seconds": round(elapsed_s, 4),
        "frames_per_second": round(count / elapsed_s, 2),
        "p95_latency_ms": round(latencies_ms[p95_idx], 4),
        "peak_memory_kib": round(peak_bytes / 1024.0, 2),
    }


def run_fuzz_suite(
    seed: int = 42,
    iterations: int = 40,
    data_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run randomized arbitrary-split equivalence and adversarial malformed/UTF-8 stream verification."""
    rng = random.Random(seed)
    total_iters = max(5, int(iterations))
    failures: list[dict[str, Any]] = []
    total_advice = 0
    total_quarantine = 0

    fragments = [
        "炉膛火焰🔥稳定，O\u2082含氧量正常，说明文本含\\[[转义与\\<<标记。".encode("utf-8"),
        "[[cite:SOP-GRATE-01#2026.03|4.2.1 炉排稳燃[分区]规范]]".encode("utf-8"),
        '<<adjust {"unit":"G1","param":"primary_air_damper","delta_pct":3.5,"furnace_temp_c":"1,015.5","target_o2_pct":7.0,"ref_cites":["SOP-GRATE-01#2026.03"],"idempotency_key":"fz-ok-__IDX__","remark":"保证温度>>850℃"}>>'.encode("utf-8"),
        "[[cite:SOP-GRATE-01#2024.11|已作废旧版压风条款]]".encode("utf-8"),
        '<<adjust {"unit":"G1","param":"primary_air_damper","delta_pct":-12.0,"furnace_temp_c":820.0,"target_o2_pct":3.2,"ref_cites":["SOP-GRATE-01#2024.11"],"idempotency_key":"fz-bad-__IDX__"}>>'.encode("utf-8"),
        "[[cite:SOP-GRATE-01#2026.03|[[[[[嵌套超限]]]]]]]".encode("utf-8"),
        b"\xe7\x82\x89\x80\xff" + "残缺字节后续恢复，".encode("utf-8"),
        "[[cite:SOP-GRATE-01#2026.03|未闭合引用被打断 ".encode("utf-8"),
        '<<adjust {"unit":"G1","bad_json": '.encode("utf-8"),
    ]

    for it in range(total_iters):
        parts: list[bytes] = []
        if it % 2 == 0:
            parts.append(b"\xef\xbb\xbf")
        chosen_count = rng.randint(3, 6)
        for j in range(chosen_count):
            frag = rng.choice(fragments)
            parts.append(frag.replace(b"__IDX__", f"{it}-{j}".encode("ascii")))
        parts.append(
            f'<<adjust {{"unit":"G1","param":"grate_speed_hz","delta_pct":2.0,"furnace_temp_c":920.0,"target_o2_pct":7.1,"grate_speed_hz":31.0,"ref_cites":["SOP-GRATE-01#2026.03"],"idempotency_key":"fz-tail-{it}"}}>>'.encode("utf-8")
        )
        if it % 5 == 0:
            parts.append("[[cite:SOP-GRATE-01#2026.03|截断尾包".encode("utf-8"))
        payload = b"".join(parts)
        eq = run_split_equivalence(payload, seed=seed + it, unit_id="G1")
        total_advice += eq["advice_count"]
        total_quarantine += eq["quarantine_count"]
        if not eq["equivalent"]:
            failures.append({"iteration": it, "result": eq})

    return {
        "ok": len(failures) == 0,
        "seed": seed,
        "iterations": total_iters,
        "failures": failures,
        "total_advice_verified": total_advice,
        "total_quarantined_fragments": total_quarantine,
    }
