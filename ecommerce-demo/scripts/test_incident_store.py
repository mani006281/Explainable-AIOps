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
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import StaticPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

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
        api_list = asyncio.run(aiops_incidents(limit=100, offset=0, status=None, severity=None))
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

        api_detail = asyncio.run(aiops_incident_detail(inc1["incident_id"]))
        _assert(api_detail["incident"]["incident_id"] == inc1["incident_id"], "GET /aiops/incidents/{id} works")

        api_patch = asyncio.run(
            aiops_update_incident_status(
                inc2["incident_id"],
                IncidentStatusUpdate(status="Acknowledged", description="Triaged"),
            )
        )
        _assert(api_patch["incident"]["status"] == "Acknowledged", "PATCH /aiops/incidents/{id}/status works")

        try:
            asyncio.run(aiops_incident_detail("INC-MISSING123"))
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

    finally:
        clear_incident_history()
        configure_incident_store(None)

    print("\n" + "=" * 64)
    print(f"  RESULT: {_passed} passed, {_failed} failed")
    print("=" * 64)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_tests())
