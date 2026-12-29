"""
ecommerce-demo/scripts/test_incident_store.py
===========================================
Isolated test suite for PostgreSQL Persistent Incident Management (Phase 2).

Safety:
* Uses an isolated in-memory SQLite database via configure_incident_store()
  and SQLAlchemy mocks for failure simulation.
* NEVER connects to, writes to, or deletes from the live ecommerce_db.
"""

from __future__ import annotations

import asyncio
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import StaticPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.incident_store as incident_store
from app.incident_store import (
    EXPLANATION_DISCLAIMER,
    IncidentDatabaseError,
    IncidentNotFoundError,
    InvalidIncidentIdError,
    InvalidIncidentStatusError,
    InvalidStatusTransitionError,
    clear_incident_history,
    configure_incident_store,
    get_incident_by_id,
    get_incident_history,
    init_incident_store,
    query_incidents,
    record_incident,
    update_incident_status,
)
from app.main import (
    IncidentStatusUpdate,
    aiops_incident_detail,
    aiops_incidents,
    aiops_update_incident_status,
)


SAMPLE_FEATURES = [
    {"feature": "response_time_ms", "mse": 0.412345},
    {"feature": "log_response_time", "mse": 0.210987},
    {"feature": "endpoint_latency", "mse": 0.105432},
    {"feature": "status_200", "mse": 0.001234},
]

_passed = 0
_failed = 0


def _assert(condition: bool, name: str, detail: str = "") -> None:
    global _passed, _failed
    if condition:
        _passed += 1
        print(f"  [PASS] {name}")
    else:
        _failed += 1
        print(f"  [FAIL] {name}" + (f" -- {detail}" if detail else ""))


def _new_isolated_engine():
    return create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )


def run_tests() -> int:
    print("=" * 64)
    print("  PERSISTENT INCIDENT MANAGEMENT — PHASE 2 TEST SUITE")
    print("=" * 64)

    test_engine = _new_isolated_engine()
    configure_incident_store(test_engine)
    clear_incident_history()

    try:
        # 1. Incident creation
        print("\n[1] Incident creation & table initialization")
        _assert(init_incident_store() is True, "init_incident_store() succeeds")
        inc1 = record_incident(
            path="/debug/test-latency",
            status_code=200,
            response_time_ms=1520.5,
            reconstruction_error=0.145,
            threshold=0.025899,
            per_feature_errors=SAMPLE_FEATURES,
        )
        _assert(inc1["persisted"] is True, "Incident marked persisted=True")
        _assert(inc1["status"] == "Open", "Initial status is Open")
        _assert(len(inc1["top_contributing_features"]) == 3, "Top 3 contributing features extracted")
        _assert("not proven causal root causes" in inc1["explanation"], "Disclaimer preserved")

        # 2. Persistent incident retrieval (simulating session/app rebind)
        print("\n[2] Persistent incident retrieval")
        fetched = get_incident_by_id(inc1["incident_id"])
        _assert(fetched["incident_id"] == inc1["incident_id"], "Retrieved same incident_id")
        _assert(fetched["path"] == "/debug/test-latency", "Retrieved path matches")

        # 3. Unique incident identifiers & 8. Multiple incidents
        print("\n[3 & 8] Unique incident IDs, multiple incidents & pagination")
        inc2 = record_incident(
            path="/orders/",
            status_code=500,
            response_time_ms=320.0,
            reconstruction_error=0.42,
            threshold=0.025899,
            per_feature_errors=SAMPLE_FEATURES,
        )
        inc3 = record_incident(
            path="/products/",
            status_code=200,
            response_time_ms=45.0,
            reconstruction_error=0.031,
            threshold=0.025899,
            per_feature_errors=SAMPLE_FEATURES,
        )
        ids = {inc1["incident_id"], inc2["incident_id"], inc3["incident_id"]}
        _assert(len(ids) == 3, "All 3 incident_ids are unique")
        _assert(inc2["severity"] == "Critical", "HTTP 500 classified as Critical severity")

        history = get_incident_history(limit=10)
        _assert(len(history) == 3, "History returns all 3 incidents")
        _assert(history[0]["incident_id"] == inc3["incident_id"], "History ordered newest first")

        page_rows, total_count, mode = query_incidents(limit=2, offset=1)
        _assert(total_count == 3 and len(page_rows) == 2 and mode == "postgresql", "Pagination works")

        # 4. Incident status update & 7. Event audit history
        print("\n[4 & 7] Incident status lifecycle & event audit history")
        ack = update_incident_status(inc1["incident_id"], "Acknowledged", "Investigating latency spike")
        _assert(ack["status"] == "Acknowledged", "Transition Open -> Acknowledged succeeded")

        res = update_incident_status(inc1["incident_id"], "Resolved", "Latency returned to baseline")
        _assert(res["status"] == "Resolved", "Transition Acknowledged -> Resolved succeeded")
        _assert(len(res["events"]) == 3, "Audit log has 3 events (created + 2 transitions)")
        _assert(
            [e["event_type"] for e in res["events"]]
            == ["incident_created", "status_changed", "status_changed"],
            "Event types recorded in chronological order",
        )
        _assert(res["events"][1]["previous_status"] == "Open", "Previous status tracked")
        _assert(res["events"][1]["new_status"] == "Acknowledged", "New status tracked")

        # 5. Invalid status & invalid transition rejection
        print("\n[5] Invalid status & lifecycle transition rejection")
        try:
            update_incident_status(inc1["incident_id"], "Closed")
            _assert(False, "Invalid status 'Closed' rejected")
        except InvalidIncidentStatusError:
            _assert(True, "Invalid status 'Closed' rejected with InvalidIncidentStatusError")

        try:
            update_incident_status(inc1["incident_id"], "Open")
            _assert(False, "Backward transition Resolved -> Open rejected")
        except InvalidStatusTransitionError:
            _assert(True, "Backward transition Resolved -> Open rejected")

        try:
            get_incident_by_id("bad id with spaces!")
            _assert(False, "Malformed incident_id rejected")
        except InvalidIncidentIdError:
            _assert(True, "Malformed incident_id rejected")

        # 6. Incident not found
        print("\n[6] Incident not found")
        try:
            get_incident_by_id("INC-DOESNOTEXIST")
            _assert(False, "Non-existent incident raises IncidentNotFoundError")
        except IncidentNotFoundError:
            _assert(True, "Non-existent incident raises IncidentNotFoundError")

        # 10. Existing API response compatibility
        print("\n[10] FastAPI endpoint compatibility")
        api_list = asyncio.run(
            aiops_incidents(
                limit=100,
                offset=0,
                status=None,
                severity=None,
                start_time=None,
                end_time=None,
                q=None,
                sort_by="timestamp_utc",
                include_priority=False,
                _principal=None,
            )
        )
        required_keys = {
            "service",
            "incident_count",
            "max_capacity",
            "explanation_disclaimer",
            "incidents",
        }
        _assert(required_keys.issubset(api_list.keys()), "GET /aiops/incidents preserves dashboard contract")
        _assert(api_list["explanation_disclaimer"] == EXPLANATION_DISCLAIMER, "Disclaimer matches")
        _assert(api_list["incident_count"] == 3, "incident_count == 3")

        api_detail = asyncio.run(aiops_incident_detail(inc1["incident_id"], _principal=None))
        _assert(api_detail["incident"]["incident_id"] == inc1["incident_id"], "GET /aiops/incidents/{id} works")

        api_patch = asyncio.run(
            aiops_update_incident_status(
                inc2["incident_id"],
                IncidentStatusUpdate(status="Acknowledged", description="Triaged"),
                principal=None,
            )
        )
        _assert(api_patch["incident"]["status"] == "Acknowledged", "PATCH /aiops/incidents/{id}/status works")

        try:
            asyncio.run(aiops_incident_detail("INC-MISSING123", _principal=None))
            _assert(False, "GET missing incident returns HTTP 404")
        except HTTPException as exc:
            _assert(exc.status_code == 404, "GET missing incident returns HTTP 404")

        # 9. Database failure handling & fallback
        print("\n[9] Database failure handling & degraded fallback")
        clear_incident_history()
        with patch("app.incident_store._SessionLocal", side_effect=OperationalError("stmt", {}, Exception("db down"))):
            fb_inc = record_incident(
                path="/payments/",
                status_code=503,
                response_time_ms=800.0,
                reconstruction_error=0.25,
                threshold=0.025899,
                per_feature_errors=SAMPLE_FEATURES,
            )
            _assert(fb_inc["persisted"] is False, "Fallback record marked persisted=False")
            _assert(fb_inc["storage_backend"] == "memory_fallback", "Fallback marked memory_fallback")

            fb_rows, fb_total, fb_mode = query_incidents(limit=10)
            _assert(fb_mode == "memory_fallback" and fb_total == 1, "Read falls back to memory_fallback")
            _assert(fb_rows[0]["incident_id"] == fb_inc["incident_id"], "Fallback incident retrievable")

            try:
                get_incident_by_id(fb_inc["incident_id"])
                _assert(False, "Explicit detail lookup raises IncidentDatabaseError on DB outage")
            except IncidentDatabaseError:
                _assert(True, "Explicit detail lookup raises IncidentDatabaseError on DB outage")

            try:
                asyncio.run(aiops_incident_detail(fb_inc["incident_id"], _principal=None))
                _assert(False, "GET detail returns HTTP 503 on DB outage")
            except HTTPException as exc:
                _assert(exc.status_code == 503, "GET detail returns HTTP 503 on DB outage")

            try:
                asyncio.run(
                    aiops_update_incident_status(
                        fb_inc["incident_id"],
                        IncidentStatusUpdate(status="Acknowledged"),
                        principal=None,
                    )
                )
                _assert(False, "PATCH status returns HTTP 503 on DB outage")
            except HTTPException as exc:
                _assert(exc.status_code == 503, "PATCH status returns HTTP 503 on DB outage")

        # 11. Direct Open -> Resolved transition, audit ordering & description persistence
        print("\n[11] Direct Open -> Resolved lifecycle & audit event ordering")
        inc_direct = record_incident(
            path="/orders/",
            status_code=200,
            response_time_ms=1900.0,
            reconstruction_error=0.18,
            threshold=0.025899,
            per_feature_errors=SAMPLE_FEATURES,
        )
        direct_res = asyncio.run(
            aiops_update_incident_status(
                inc_direct["incident_id"],
                IncidentStatusUpdate(status="Resolved", description="Auto-cleared transient spike"),
                principal=None,
            )
        )
        direct_inc = direct_res["incident"]
        _assert(direct_inc["status"] == "Resolved", "Direct Open -> Resolved transition succeeded")
        _assert(len(direct_inc["events"]) == 2, "Direct resolution has 2 audit events")
        _assert(
            direct_inc["events"][0]["previous_status"] is None
            and direct_inc["events"][0]["new_status"] == "Open",
            "Creation event records None -> Open",
        )
        _assert(
            direct_inc["events"][1]["previous_status"] == "Open"
            and direct_inc["events"][1]["new_status"] == "Resolved",
            "Resolution event records Open -> Resolved",
        )
        _assert(
            direct_inc["events"][1]["description"] == "Auto-cleared transient spike",
            "Custom operator description persisted on audit event",
        )
        event_ids = [e["event_id"] for e in direct_inc["events"]]
        _assert(len(set(event_ids)) == 2 and all(eid.startswith("EVT-") for eid in event_ids), "Audit event_ids are unique EVT-* IDs")
        ts_list = [datetime.fromisoformat(e["event_timestamp"]) for e in direct_inc["events"]]
        _assert(ts_list[0] <= ts_list[1], "Audit events are ordered chronologically")
        _assert(
            datetime.fromisoformat(direct_inc["updated_at"]) >= datetime.fromisoformat(direct_inc["timestamp_utc"]),
            "updated_at >= timestamp_utc after transition",
        )

        # 12. Exhaustive invalid transitions & HTTP status mapping via API
        print("\n[12] Invalid lifecycle transitions & error HTTP status codes")
        # inc2 is currently Acknowledged (from section 10)
        for bad_target in ("Open", "Acknowledged"):
            try:
                asyncio.run(
                    aiops_update_incident_status(
                        inc2["incident_id"],
                        IncidentStatusUpdate(status=bad_target),
                        principal=None,
                    )
                )
                _assert(False, f"Transition Acknowledged -> {bad_target} rejected with 409")
            except HTTPException as exc:
                _assert(exc.status_code == 409, f"Transition Acknowledged -> {bad_target} returns HTTP 409")

        # inc_direct is currently Resolved (terminal state)
        for bad_target in ("Acknowledged", "Resolved"):
            try:
                asyncio.run(
                    aiops_update_incident_status(
                        inc_direct["incident_id"],
                        IncidentStatusUpdate(status=bad_target),
                        principal=None,
                    )
                )
                _assert(False, f"Transition Resolved -> {bad_target} rejected with 409")
            except HTTPException as exc:
                _assert(exc.status_code == 409, f"Transition Resolved -> {bad_target} returns HTTP 409")

        # Open -> Open rejected
        try:
            asyncio.run(
                aiops_update_incident_status(
                    inc3["incident_id"],
                    IncidentStatusUpdate(status="Open"),
                    principal=None,
                )
            )
            _assert(False, "Transition Open -> Open returns HTTP 409")
        except HTTPException as exc:
            _assert(exc.status_code == 409, "Transition Open -> Open returns HTTP 409")

        # Invalid status name via PATCH -> 400
        try:
            asyncio.run(
                aiops_update_incident_status(
                    inc3["incident_id"],
                    IncidentStatusUpdate(status="InvalidState"),
                    principal=None,
                )
            )
            _assert(False, "PATCH invalid status returns HTTP 400")
        except HTTPException as exc:
            _assert(exc.status_code == 400, "PATCH invalid status returns HTTP 400")

        # Invalid incident_id format via PATCH -> 400
        try:
            asyncio.run(
                aiops_update_incident_status(
                    "bad id!",
                    IncidentStatusUpdate(status="Acknowledged"),
                    principal=None,
                )
            )
            _assert(False, "PATCH malformed incident_id returns HTTP 400")
        except HTTPException as exc:
            _assert(exc.status_code == 400, "PATCH malformed incident_id returns HTTP 400")

        # Nonexistent incident_id via PATCH -> 404
        try:
            asyncio.run(
                aiops_update_incident_status(
                    "INC-NONEXISTENT99",
                    IncidentStatusUpdate(status="Acknowledged"),
                    principal=None,
                )
            )
            _assert(False, "PATCH nonexistent incident_id returns HTTP 404")
        except HTTPException as exc:
            _assert(exc.status_code == 404, "PATCH nonexistent incident_id returns HTTP 404")

        # 13. Status & severity filtering on GET /aiops/incidents
        print("\n[13] Incident listing filters (status & severity)")
        resolved_list = asyncio.run(
            aiops_incidents(
                limit=100,
                offset=0,
                status="Resolved",
                severity=None,
                start_time=None,
                end_time=None,
                q=None,
                sort_by="timestamp_utc",
                include_priority=False,
                _principal=None,
            )
        )
        _assert(
            resolved_list["incident_count"] == 2
            and all(i["status"] == "Resolved" for i in resolved_list["incidents"]),
            "status='Resolved' filter returns only Resolved incidents",
        )
        crit_list = asyncio.run(
            aiops_incidents(
                limit=100,
                offset=0,
                status=None,
                severity="Critical",
                start_time=None,
                end_time=None,
                q=None,
                sort_by="timestamp_utc",
                include_priority=False,
                _principal=None,
            )
        )
        expected_critical_ids = {inc1["incident_id"], inc2["incident_id"], inc_direct["incident_id"]}
        actual_critical_ids = {i["incident_id"] for i in crit_list["incidents"]}
        _assert(
            crit_list["incident_count"] == 3
            and actual_critical_ids == expected_critical_ids
            and all(i["severity"] == "Critical" for i in crit_list["incidents"]),
            "severity='Critical' filter returns all and only Critical incidents",
        )
        low_list = asyncio.run(
            aiops_incidents(
                limit=100,
                offset=0,
                status=None,
                severity="Low",
                start_time=None,
                end_time=None,
                q=None,
                sort_by="timestamp_utc",
                include_priority=False,
                _principal=None,
            )
        )
        _assert(
            low_list["incident_count"] == 1
            and low_list["incidents"][0]["incident_id"] == inc3["incident_id"]
            and low_list["incidents"][0]["severity"] == "Low",
            "severity='Low' filter returns only the Low severity incident",
        )
        try:
            asyncio.run(
                aiops_incidents(
                    limit=100,
                    offset=0,
                    status="Unknown",
                    severity=None,
                    start_time=None,
                    end_time=None,
                    q=None,
                    sort_by="timestamp_utc",
                    include_priority=False,
                    _principal=None,
                )
            )
            _assert(False, "Invalid status filter returns HTTP 400")
        except HTTPException as exc:
            _assert(exc.status_code == 400, "Invalid status filter returns HTTP 400")

        # 14. Restart persistence simulation (fresh engine pointing to same isolated DB file)
        print("\n[14] Persistence across simulated engine/server restart")
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = Path(tmpdir) / "isolated_restart_test.db"
            engine_a = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
            configure_incident_store(engine_a)
            init_incident_store()

            persisted_inc = record_incident(
                path="/products/",
                status_code=500,
                response_time_ms=450.0,
                reconstruction_error=0.33,
                threshold=0.025899,
                per_feature_errors=SAMPLE_FEATURES,
            )
            update_incident_status(persisted_inc["incident_id"], "Acknowledged", "Before restart")
            engine_a.dispose()

            engine_b = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
            configure_incident_store(engine_b)
            _assert(init_incident_store() is True, "init_incident_store() succeeds after simulated restart")
            reloaded = get_incident_by_id(persisted_inc["incident_id"])
            _assert(reloaded["status"] == "Acknowledged", "Incident status persisted across restart")
            _assert(len(reloaded["events"]) == 2, "Audit events persisted across restart")
            _assert(reloaded["events"][1]["description"] == "Before restart", "Event description persisted across restart")
            engine_b.dispose()

        # 15. L2 row-level locking & duplicate transition protection
        print("\n[15] Concurrent-safe row locking & duplicate transition guards")
        configure_incident_store(test_engine)
        init_incident_store()
        l2_inc = record_incident(
            path="/orders/",
            status_code=500,
            response_time_ms=980.0,
            reconstruction_error=0.28,
            threshold=0.025899,
            per_feature_errors=SAMPLE_FEATURES,
        )

        orig_session_factory = incident_store._SessionLocal
        pre_commit_stmts = []
        committed_flag = False

        def _spied_session_factory():
            sess = orig_session_factory()
            real_execute = sess.execute
            real_commit = sess.commit

            def _spy_execute(statement, *args, **kwargs):
                if not committed_flag:
                    pre_commit_stmts.append(statement)
                return real_execute(statement, *args, **kwargs)

            def _spy_commit():
                nonlocal committed_flag
                committed_flag = True
                return real_commit()

            sess.execute = _spy_execute
            sess.commit = _spy_commit
            return sess

        with patch("app.incident_store._SessionLocal", side_effect=_spied_session_factory):
            ack_l2 = update_incident_status(
                l2_inc["incident_id"],
                "Acknowledged",
                "First acknowledgment with row lock",
            )

        _assert(
            len(pre_commit_stmts) == 1,
            "Initial status-update lookup executes a single query without eager-loading extra queries",
            f"pre_commit_queries={len(pre_commit_stmts)}",
        )
        pg_compiled_sql = str(
            pre_commit_stmts[0].compile(dialect=postgresql.dialect())
        )
        pg_sql_upper = pg_compiled_sql.upper()
        pg_sql_lower = pg_compiled_sql.lower()
        _assert(
            "FOR UPDATE" in pg_sql_upper
            and "JOIN" not in pg_sql_upper
            and "aiops_incident_events" not in pg_sql_lower,
            "Compiled PostgreSQL initial status-update query uses FOR UPDATE without eager-loading join",
            pg_compiled_sql,
        )

        ack_status_events = [e for e in ack_l2["events"] if e["event_type"] == "status_changed"]
        _assert(
            ack_l2["status"] == "Acknowledged"
            and len(ack_status_events) == 1
            and ack_status_events[0]["previous_status"] == "Open"
            and ack_status_events[0]["new_status"] == "Acknowledged",
            "Single status_changed event recorded with accurate Open -> Acknowledged transition",
        )

        # Sequential duplicate transition must fail with HTTP 409 and record no duplicate event
        try:
            asyncio.run(
                aiops_update_incident_status(
                    l2_inc["incident_id"],
                    IncidentStatusUpdate(status="Acknowledged", description="Duplicate click"),
                    principal=None,
                )
            )
            _assert(False, "Sequential duplicate Acknowledged -> Acknowledged returns HTTP 409")
        except HTTPException as exc:
            _assert(
                exc.status_code == 409,
                "Sequential duplicate Acknowledged -> Acknowledged returns HTTP 409",
            )

        after_dup = get_incident_by_id(l2_inc["incident_id"])
        dup_status_events = [e for e in after_dup["events"] if e["event_type"] == "status_changed"]
        _assert(
            after_dup["status"] == "Acknowledged"
            and len(after_dup["events"]) == 2
            and len(dup_status_events) == 1,
            "Rejected duplicate transition creates zero extra lifecycle audit events",
        )

        # Valid next transition Acknowledged -> Resolved records accurate previous/new statuses
        res_l2 = asyncio.run(
            aiops_update_incident_status(
                l2_inc["incident_id"],
                IncidentStatusUpdate(status="Resolved", description="Mitigated"),
                principal=None,
            )
        )["incident"]
        res_status_events = [e for e in res_l2["events"] if e["event_type"] == "status_changed"]
        _assert(
            res_l2["status"] == "Resolved"
            and len(res_l2["events"]) == 3
            and len(res_status_events) == 2
            and res_status_events[1]["previous_status"] == "Acknowledged"
            and res_status_events[1]["new_status"] == "Resolved",
            "Second lifecycle transition records accurate Acknowledged -> Resolved event",
        )

        # Terminal duplicate transition returns HTTP 409 with zero extra events
        try:
            asyncio.run(
                aiops_update_incident_status(
                    l2_inc["incident_id"],
                    IncidentStatusUpdate(status="Resolved", description="Duplicate resolve"),
                    principal=None,
                )
            )
            _assert(False, "Sequential duplicate Resolved -> Resolved returns HTTP 409")
        except HTTPException as exc:
            _assert(
                exc.status_code == 409,
                "Sequential duplicate Resolved -> Resolved returns HTTP 409",
            )

        after_term_dup = get_incident_by_id(l2_inc["incident_id"])
        _assert(
            after_term_dup["status"] == "Resolved" and len(after_term_dup["events"]) == 3,
            "Rejected terminal duplicate transition preserves Resolved status and 3 audit events",
        )

    finally:
        clear_incident_history()
        configure_incident_store(None)

    print("\n" + "=" * 64)
    print(f"  RESULT: {_passed} passed, {_failed} failed")
    print("=" * 64)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_tests())
