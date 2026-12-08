from __future__ import annotations

import base64
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from grate_boiler_cite.coordinator import GrateBoilerCiteCoordinator
from grate_boiler_cite.http_api import create_http_server
from grate_boiler_cite.stream_resume_journal import (
    ResumeContentConflictError,
    ResumeRangeGapError,
)


def _http_json(url: str, *, method: str = "GET", payload: dict | None = None):
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _mixed_stream() -> bytes:
    return (
        b"\xef\xbb\xbf"
        + "炉膛工况稳定，烟气氧量6.8%。".encode("utf-8")
        + "[[cite:SOP-GRATE-01#2026.03|4.2.1 稳燃[分区]条款]]".encode("utf-8")
        + (
            '<<adjust {"unit":"G1","param":"primary_air_damper","delta_pct":3.5,'
            '"furnace_temp_c":"1,015.5","target_o2_pct":7.0,'
            '"ref_cites":["SOP-GRATE-01#2026.03"],"idempotency_key":"rs-adv-1",'
            '"remark":"保证温度>>850℃"}>>'
        ).encode("utf-8")
        + "[[cite:SOP-GRATE-01#2024.11|作废旧规程]]".encode("utf-8")
        + "结尾说明".encode("utf-8")
    )


def _signature(coord: GrateBoilerCiteCoordinator, session_id: str):
    advice = sorted(
        (
            a.unit_id,
            a.idempotency_key,
            a.param,
            a.payload_hash,
            tuple(sorted(a.ref_cites)),
        )
        for a in coord.store.list_committed_advice(limit=500)
    )
    quarantine = sorted(
        (
            q.reason_code.value,
            q.byte_start,
            q.byte_end,
            q.char_start,
            q.snippet,
        )
        for q in coord.quarantine.list_entries(session_id=session_id, limit=500)
    )
    return advice, quarantine


class TestStreamResumeJournal(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_resume_")
        self._data_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_offset_retry_dedup_partial_conflict_and_gap(self) -> None:
        data = self._data_dir / "db1"
        coord = GrateBoilerCiteCoordinator(data)
        try:
            coord.open_session("G1", session_id="s")
            coord.feed_chunk("s", b"abcdefgh", byte_offset=0)

            # Identical full retry: deduped, durable offset unchanged.
            dedup = coord.feed_chunk("s", b"abcdefgh", byte_offset=0)
            self.assertEqual(dedup["resume"]["ingest_disposition"], "retry_deduped")
            self.assertEqual(dedup["resume"]["durable_byte_offset"], 8)

            # Overlapping retry: shared prefix skipped, only fresh bytes journaled.
            partial = coord.feed_chunk("s", b"ghIJ", byte_offset=6)
            self.assertEqual(partial["resume"]["ingest_disposition"], "retry_partial")
            self.assertEqual(partial["resume"]["skipped_prefix_bytes"], 2)
            self.assertEqual(coord.resume_journal.durable_offset("s"), 10)

            # Same offset, different content -> conflict, journal untouched.
            with self.assertRaises(ResumeContentConflictError):
                coord.feed_chunk("s", b"abX", byte_offset=0)
            self.assertEqual(coord.resume_journal.durable_offset("s"), 10)

            # Offset beyond durable tail -> gap, journal untouched.
            with self.assertRaises(ResumeRangeGapError):
                coord.feed_chunk("s", b"zz", byte_offset=99)
            self.assertEqual(coord.resume_journal.durable_offset("s"), 10)

            # Reassembled durable bytes equal the logical concatenation.
            self.assertEqual(
                coord.resume_journal.load_replay_bytes("s")[0], b"abcdefghIJ"
            )
        finally:
            coord.close()

    def test_restart_replay_byte_by_byte_equals_whole_packet(self) -> None:
        stream = _mixed_stream()

        whole_dir = self._data_dir / "whole"
        whole_coord = GrateBoilerCiteCoordinator(whole_dir)
        try:
            whole_coord.open_session("G1", session_id="w")
            whole_coord.feed_chunk("w", stream, byte_offset=0, finalize=True)
            whole_sig = _signature(whole_coord, "w")
        finally:
            whole_coord.close()

        # Byte-by-byte ingestion with several restarts, each landing mid-frame.
        rb_dir = self._data_dir / "rb"
        cuts = [
            stream.index(b"[[cite:") + 5,          # half citation
            stream.index(b"<<adjust") + 4,          # half adjustment opener
            len(stream) - 7,                        # trailing narrative
        ]
        coord = GrateBoilerCiteCoordinator(rb_dir)
        pos = 0
        try:
            coord.open_session("G1", session_id="r")
            for cut in cuts:
                for i in range(pos, cut):
                    coord.feed_chunk("r", stream[i : i + 1], byte_offset=i)
                coord.close()
                coord = GrateBoilerCiteCoordinator(rb_dir)
                coord.resume_session("r")
                pos = cut
            for i in range(pos, len(stream)):
                coord.feed_chunk(
                    "r",
                    stream[i : i + 1],
                    byte_offset=i,
                    finalize=(i == len(stream) - 1),
                )
            rb_sig = _signature(coord, "r")
            journal = coord.resume_journal.load_replay_bytes("r")[0]
        finally:
            coord.close()

        self.assertEqual(rb_sig, whole_sig)
        self.assertEqual(journal, stream)

    def test_repeated_restarts_do_not_duplicate_side_effects(self) -> None:
        stream = _mixed_stream()
        data = self._data_dir / "db2"
        coord = GrateBoilerCiteCoordinator(data)
        try:
            coord.open_session("G1", session_id="s")
            cut = len(stream) // 2
            for i in range(cut):
                coord.feed_chunk("s", stream[i : i + 1], byte_offset=i)
        finally:
            coord.close()

        for _ in range(3):
            coord = GrateBoilerCiteCoordinator(data)
            try:
                coord.resume_session("s")
            finally:
                coord.close()

        coord = GrateBoilerCiteCoordinator(data)
        try:
            coord.resume_session("s")
            for i in range(cut, len(stream)):
                coord.feed_chunk(
                    "s",
                    stream[i : i + 1],
                    byte_offset=i,
                    finalize=(i == len(stream) - 1),
                )
            advice = coord.store.list_committed_advice(limit=500)
            quarantine = coord.quarantine.list_entries(session_id="s", limit=500)
            self.assertEqual(len(advice), 1)
            self.assertEqual(len(quarantine), 1)
            self.assertEqual(quarantine[0].reason_code.value, "REVOKED_SOP_REFERENCE")
        finally:
            coord.close()

    def test_idempotent_advice_retry_returns_original_without_duplicate(self) -> None:
        data = self._data_dir / "db3"
        coord = GrateBoilerCiteCoordinator(data)
        try:
            coord.open_session("G1", session_id="s")
            frame = (
                '<<adjust {"unit":"G1","param":"primary_air_damper","delta_pct":2.0,'
                '"furnace_temp_c":905.0,"target_o2_pct":7.0,'
                '"ref_cites":["SOP-GRATE-01#2026.03"],"idempotency_key":"idem-x"}>>'
            ).encode("utf-8")
            first = coord.feed_chunk("s", frame, byte_offset=0, finalize=False)
            self.assertEqual(len(first["committed_advice"]), 1)

            # Re-send the identical range from zero: the byte journal fully deduplicates it
            # (nothing re-enters the parser), so the advice ledger stays at exactly one row.
            retry = coord.feed_chunk("s", frame, byte_offset=0, finalize=False)
            self.assertEqual(len(retry["committed_advice"]), 0)
            self.assertEqual(retry["resume"]["ingest_disposition"], "retry_deduped")
            self.assertEqual(len(coord.store.list_committed_advice(limit=10)), 1)

            # A genuine parser-level duplicate (fresh bytes, same idempotency key) returns the
            # original advice through the dedup path rather than inserting a second row.
            dup_frame = frame.replace(b"idem-x", b"idem-x", 1)
            offset = len(frame)
            second = coord.feed_chunk("s", dup_frame, byte_offset=offset, finalize=False)
            self.assertEqual(len(second["committed_advice"]), 0)
            self.assertEqual(len(second["deduplicated_advice"]), 1)
            self.assertEqual(len(coord.store.list_committed_advice(limit=10)), 1)

            # Same idempotency key with different payload on another session is quarantined
            # (the underlying store rejects the reused key with a payload-hash conflict).
            conflicting = frame.replace(b"905.0", b"909.0")
            coord.open_session("G1", session_id="s2")
            out = coord.feed_chunk("s2", conflicting, byte_offset=0, finalize=True)
            self.assertEqual(out["committed_advice"], [])
            self.assertTrue(
                any(
                    q.get("reason_code") == "MALFORMED_SYNTAX"
                    for q in out["quarantined"]
                )
            )
            self.assertEqual(len(coord.store.list_committed_advice(limit=10)), 1)
        finally:
            coord.close()

    def test_unclosed_citation_judged_under_current_policy_after_switch_and_restart(self) -> None:
        head = (
            "炉排问答：".encode("utf-8")
            + "[[cite:SOP-GRATE-02#2026.02|二燃室氧量".encode("utf-8")
        )
        tail = "条款]]".encode("utf-8") + "续完".encode("utf-8")
        data = self._data_dir / "db4"

        coord = GrateBoilerCiteCoordinator(data)
        try:
            coord.open_session("G2", session_id="ps")
            coord.feed_chunk("ps", head, byte_offset=0)
            self.assertEqual(coord.quarantine.list_entries(session_id="ps"), [])
            coord.revoke_sop(1, "SOP-GRATE-02", "2026.02", "规程升版废止")
            self.assertEqual(
                coord.store.get_checkpoint("ps").open_frame_policy_version, 2
            )
        finally:
            coord.close()

        coord = GrateBoilerCiteCoordinator(data)
        try:
            recovery = coord.resume_session("ps")
            self.assertEqual(recovery["durable_byte_offset"], len(head))
            # Recovery restores the open frame and the pinned current policy version.
            self.assertEqual(
                coord.arbiter.get_open_frame_policy_version("ps"), 2
            )
            # Drive the closing delimiter through the recovered parser/arbiter directly: the
            # citation verdict must follow the current (v2) catalog and quarantine as revoked.
            from grate_boiler_cite.cjk_utf8_assembler.service import IncrementalUtf8Assembler

            pipe = coord._pipelines["ps"]
            chars = IncrementalUtf8Assembler().feed("条款]]".encode("utf-8")).chars
            tokens = pipe.lexer.feed(chars)
            tokens.extend(pipe.lexer.finalize())
            events = pipe.fsm.feed(tokens)
            decisions = coord.arbiter.arbitrate_events(
                session_id="ps",
                unit_id="G2",
                bound_policy_version=1,
                events=events,
            )
            actions = {d.action.value for d in decisions}
            self.assertIn("quarantine_rejected", actions)
            codes = {q.reason_code.value for q in coord.quarantine.list_entries(session_id="ps")}
            self.assertIn("REVOKED_SOP_REFERENCE", codes)
        finally:
            coord.close()

    def test_concurrent_policy_switch_during_replay_pins_open_frame(self) -> None:
        # A policy switch arriving while a replayed half-citation is open pins the live
        # policy version. The session becomes stale (terminal for ingestion), but the pin is
        # durably retained across another restart for audit/rebuild purposes.
        from grate_boiler_cite.furnace_stream_hub import SessionClosedError

        head = "[[cite:SOP-GRATE-02#2026.02|氧量".encode("utf-8")
        data = self._data_dir / "db5"
        coord = GrateBoilerCiteCoordinator(data)
        try:
            coord.open_session("G2", session_id="c")
            coord.feed_chunk("c", head, byte_offset=0)
        finally:
            coord.close()

        coord = GrateBoilerCiteCoordinator(data)
        try:
            coord.resume_session("c")  # replay restores the half citation
            coord.revoke_sop(1, "SOP-GRATE-02", "2026.02", "concurrent switch")
            # The open-frame pin captures the live version even though the session is stale.
            self.assertEqual(
                coord.store.get_checkpoint("c").open_frame_policy_version, 2
            )
            # A stale session rejects new ingestion; the pin is durable for a later reopen.
            with self.assertRaises(SessionClosedError):
                coord.feed_chunk("c", "条款]]".encode("utf-8"), finalize=True)
        finally:
            coord.close()

        # A further restart replays the journal and retains both the stale lifecycle state
        # and the pinned current policy version without dropping any durable bytes.
        coord = GrateBoilerCiteCoordinator(data)
        try:
            recovery = coord.resume_session("c")
            self.assertEqual(recovery["durable_byte_offset"], len(head))
            self.assertEqual(
                coord.store.get_checkpoint("c").open_frame_policy_version, 2
            )
            desc = coord.hub.get_session("c")
            self.assertEqual(desc.state.value, "invalidated")
            self.assertEqual(
                coord.store.get_checkpoint("c").status, "stale_invalidated"
            )
        finally:
            coord.close()

    def test_open_citation_switch_records_current_version_pin(self) -> None:
        # Without a restart: a citation left open when the policy switches gets the live
        # version pinned on its checkpoint; closing it before any switch uses the bound one.
        head = "[[cite:SOP-GRATE-02#2026.02|氧量".encode("utf-8")
        data = self._data_dir / "db7"
        coord = GrateBoilerCiteCoordinator(data)
        try:
            coord.open_session("G1", session_id="live")
            coord.feed_chunk("live", head, byte_offset=0)
            self.assertIsNone(
                coord.store.get_checkpoint("live").open_frame_policy_version
            )
            coord.revoke_sop(1, "SOP-GRATE-02", "2026.02", "live switch")
            # Open citation => current version pinned even though session turns stale.
            self.assertEqual(
                coord.store.get_checkpoint("live").open_frame_policy_version, 2
            )
            self.assertEqual(
                coord.arbiter.get_open_frame_policy_version("live"), 2
            )
        finally:
            coord.close()

    def test_http_resume_offset_conflict_and_gap_endpoints(self) -> None:
        data = self._data_dir / "db6"
        coord = GrateBoilerCiteCoordinator(data)
        server = create_http_server(coord, host="127.0.0.1", port=0)
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            st, _ = _http_json(
                f"{base}/api/v1/sessions",
                method="POST",
                payload={"unit_id": "G1", "session_id": "http-rs"},
            )
            self.assertEqual(st, 201)

            payload = "炉温910℃正文".encode("utf-8")
            st, ok = _http_json(
                f"{base}/api/v1/sessions/http-rs/chunks",
                method="POST",
                payload={"chunk_b64": base64.b64encode(payload).decode("ascii"),
                         "byte_offset": 0},
            )
            self.assertEqual(st, 200)
            self.assertEqual(ok["resume"]["durable_byte_offset"], len(payload))

            # Content conflict via HTTP.
            bad = payload[:3] + b"\xff\xfe"
            st, conflict = _http_json(
                f"{base}/api/v1/sessions/http-rs/chunks",
                method="POST",
                payload={"chunk_b64": base64.b64encode(bad).decode("ascii"),
                         "byte_offset": 0},
            )
            self.assertEqual(st, 409)
            self.assertEqual(conflict["error_code"], "CHUNK_CONTENT_CONFLICT")

            # Range gap via HTTP.
            st, gap = _http_json(
                f"{base}/api/v1/sessions/http-rs/chunks",
                method="POST",
                payload={"text": "x", "byte_offset": len(payload) + 50},
            )
            self.assertEqual(st, 400)
            self.assertEqual(gap["error_code"], "RANGE_GAP")

            # Resume endpoint rebuilds state from the durable journal.
            st, recovered = _http_json(
                f"{base}/api/v1/sessions/http-rs/resume",
                method="POST",
                payload={},
            )
            self.assertEqual(st, 200)
            self.assertTrue(recovered["ok"])
            self.assertEqual(
                recovered["recovery"]["durable_byte_offset"], len(payload)
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            coord.close()


if __name__ == "__main__":
    unittest.main()
