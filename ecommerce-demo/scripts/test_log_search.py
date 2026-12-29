"""
ecommerce-demo/scripts/test_log_search.py
=======================================
Stage 5 isolated test suite for Phase 3 (Log Search & Filter API).

Safety:
* Uses an isolated in-memory SQLite database (StaticPool) with FK enforcement.
* NEVER connects to, writes to, or modifies the live ecommerce_db.
* Restores patched engines, fallback buffers, and detector state in `finally`.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.anomaly_detection as anomaly_detection
import app.database as app_db
import app.incident_store as incident_store
import app.log_ingestion as log_ingestion
from app.incident_models import AiopsIncidentLogLink, AiopsLog
from app.main import app as fastapi_app


_passed = 0
_failed = 0
_failed_names: list[str] = []


def _assert(condition: bool, name: str, detail: str = "") -> None:
    global _passed, _failed
    if condition:
        _passed += 1
        print(f"  [PASS] {name}")
    else:
        _failed += 1
        msg = f"{name}" + (f" -- {detail}" if detail else "")
        _failed_names.append(msg)
        print(f"  [FAIL] {msg}")


def _new_isolated_sqlite_engine():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_conn, _connection_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


async def _asgi_request(
    method: str,
    path: str,
    params: dict | None = None,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict, dict[str, str]]:
    """Invoke the real FastAPI ASGI app in-process without needing httpx."""
    raw_headers = [(b"host", b"testserver"), (b"content-type", b"application/json")]
    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    query_bytes = urlencode(params, doseq=True).encode("latin-1") if params else b""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": query_bytes,
        "headers": raw_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 500
    resp_headers: dict[str, str] = {}
    resp_chunks: list[bytes] = []

    async def send(message):
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = message["status"]
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            resp_chunks.append(message.get("body", b""))

    await fastapi_app(scope, receive, send)
    raw_resp = b"".join(resp_chunks).decode("utf-8")
    return status_code, json.loads(raw_resp) if raw_resp else {}, resp_headers


def _call_api(
    method: str,
    path: str,
    params: dict | None = None,
    payload: object | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict, dict[str, str]]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    return asyncio.run(
        _asgi_request(method, path, params=params, body=body, headers=headers)
    )


def run_tests() -> int:
    print("=" * 66)
    print("  LOG SEARCH & FILTER API — STAGE 5 ISOLATED TESTS")
    print("=" * 66)

    saved_auth_enabled = os.environ.get("AIOPS_AUTH_ENABLED")
    test_engine = _new_isolated_sqlite_engine()
    log_ingestion.configure_log_store(test_engine)
    incident_store.configure_incident_store(test_engine)
    log_ingestion.clear_log_fallback()
    incident_store.clear_incident_history()
    anomaly_detection.reset_window()

    try:
        os.environ["AIOPS_AUTH_ENABLED"] = "false"
        # 18. Test database isolation
        print("\n[1] Isolated SQLite engine verification")
        _assert(
            log_ingestion._active_engine is not app_db.engine,
            "log_ingestion is NOT using production ecommerce_db engine",
        )
        _assert(
            incident_store._active_engine is not app_db.engine,
            "incident_store is NOT using production ecommerce_db engine",
        )
        _assert(log_ingestion.init_log_store() is True, "init_log_store() succeeds")
        _assert(incident_store.init_incident_store() is True, "init_incident_store() succeeds")

        # Seed deterministic logs across services, severities, endpoints, timestamps
        base_dt = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
        seeded_logs = []
        specs = [
            dict(
                message="Cache warmup complete 100%_ready",
                service="catalog-service",
                severity="DEBUG",
                request_id="req-seed-001",
                method="GET",
                path="/products/",
                status_code=200,
                response_time_ms=12.5,
                timestamp_utc=base_dt + timedelta(seconds=10),
            ),
            dict(
                message="Order fetched successfully",
                service="orders-service",
                severity="INFO",
                request_id="req-seed-002",
                method="GET",
                path="/orders/",
                status_code=200,
                response_time_ms=45.0,
                timestamp_utc=base_dt + timedelta(seconds=20),
            ),
            dict(
                message="Upstream payment gateway timeout retry",
                service="payments-service",
                severity="WARNING",
                request_id="req-seed-003",
                method="POST",
                path="/payments/",
                status_code=504,
                response_time_ms=1500.0,
                timestamp_utc=base_dt + timedelta(seconds=30),
            ),
            dict(
                message="Database connection TIMEOUT on checkout",
                service="orders-service",
                severity="ERROR",
                request_id="req-seed-004",
                method="POST",
                path="/orders/",
                status_code=500,
                response_time_ms=3200.0,
                timestamp_utc=base_dt + timedelta(seconds=40),
            ),
            dict(
                message="Critical payment processor outage",
                service="payments-service",
                severity="CRITICAL",
                request_id="req-seed-005",
                method="POST",
                path="/payments/",
                status_code=503,
                response_time_ms=4800.0,
                timestamp_utc=base_dt + timedelta(seconds=40),  # same ts as #4 for tie-breaker
            ),
            dict(
                message="Health check ok without status",
                service="api-gateway",
                severity="INFO",
                request_id="req-seed-006",
                method="GET",
                path="/health",
                status_code=None,
                response_time_ms=None,
                timestamp_utc=base_dt + timedelta(seconds=50),
            ),
        ]
        for spec in specs:
            seeded_logs.append(log_ingestion.insert_log_record(**spec))

        # 1. Keyword search & SQL wildcard escaping
        print("\n[2] Keyword search & LIKE wildcard escaping")
        st_q, res_q, _ = _call_api("GET", "/aiops/logs", params={"q": "timeout"})
        _assert(
            st_q == 200
            and res_q["total_count"] == 2
            and res_q["log_count"] == 2
            and all("timeout" in row["message"].lower() for row in res_q["logs"]),
            "Case-insensitive keyword search q='timeout' matches 2 logs",
        )
        st_wild_pct, res_wild_pct, _ = _call_api("GET", "/aiops/logs", params={"q": "100%_ready"})
        _assert(
            st_wild_pct == 200
            and res_wild_pct["total_count"] == 1
            and res_wild_pct["logs"][0]["log_id"] == seeded_logs[0]["log_id"],
            "Literal % and _ in q match exact text without wildcard expansion",
        )
        st_wild_only, res_wild_only, _ = _call_api("GET", "/aiops/logs", params={"q": "%%%"})
        _assert(
            st_wild_only == 200 and res_wild_only["total_count"] == 0,
            "Escaped '%' query does not act as wildcard matching all logs",
        )

        # 2. Individual filters
        print("\n[3] Individual filters (severity, service, endpoint, request_id)")
        st_sev, res_sev, _ = _call_api("GET", "/aiops/logs", params={"severity": "error"})
        _assert(
            st_sev == 200
            and res_sev["total_count"] == 1
            and res_sev["logs"][0]["severity"] == "ERROR",
            "Filter by severity (case-insensitive) returns only ERROR logs",
        )
        st_svc, res_svc, _ = _call_api("GET", "/aiops/logs", params={"service": "payments-service"})
        _assert(
            st_svc == 200
            and res_svc["total_count"] == 2
            and all(r["service"] == "payments-service" for r in res_svc["logs"]),
            "Filter by service returns exact service matches",
        )
        st_ep, res_ep, _ = _call_api("GET", "/aiops/logs", params={"endpoint": "/orders/?ignored=1"})
        _assert(
            st_ep == 200
            and res_ep["total_count"] == 2
            and all(r["path"] == "/orders/" for r in res_ep["logs"]),
            "Filter by endpoint strips query string and matches path",
        )
        st_rid, res_rid, _ = _call_api("GET", "/aiops/logs", params={"request_id": "req-seed-004"})
        _assert(
            st_rid == 200
            and res_rid["total_count"] == 1
            and res_rid["logs"][0]["log_id"] == seeded_logs[3]["log_id"],
            "Filter by request_id returns exact log",
        )

        # 3. Combined filters
        print("\n[4] Combined filters")
        st_combo, res_combo, _ = _call_api(
            "GET",
            "/aiops/logs",
            params={
                "q": "timeout",
                "severity": "ERROR",
                "service": "orders-service",
                "endpoint": "/orders/",
                "request_id": "req-seed-004",
            },
        )
        _assert(
            st_combo == 200
            and res_combo["total_count"] == 1
            and res_combo["logs"][0]["log_id"] == seeded_logs[3]["log_id"],
            "Combined q + severity + service + endpoint + request_id narrows cleanly",
        )

        # 4. Date/time range filtering
        print("\n[5] Date/time range filtering (UTC, offsets, inclusive bounds)")
        st_range, res_range, _ = _call_api(
            "GET",
            "/aiops/logs",
            params={
                "start_time": (base_dt + timedelta(seconds=20)).isoformat(),
                "end_time": (base_dt + timedelta(seconds=40)).isoformat(),
            },
        )
        _assert(
            st_range == 200 and res_range["total_count"] == 4,
            "Inclusive start_time..end_time range returns 4 logs",
        )
        # Convert +05:30 offset for base_dt + 50s -> 17:30:50+05:30 == 12:00:50Z
        ist_start = (base_dt + timedelta(seconds=50)).astimezone(timezone(timedelta(hours=5, minutes=30))).isoformat()
        st_tz, res_tz, _ = _call_api("GET", "/aiops/logs", params={"start_time": ist_start})
        _assert(
            st_tz == 200
            and res_tz["total_count"] == 1
            and res_tz["logs"][0]["log_id"] == seeded_logs[5]["log_id"],
            "Timezone offset start_time converted to UTC accurately",
        )
        st_inv_range, _res_inv, _ = _call_api(
            "GET",
            "/aiops/logs",
            params={
                "start_time": (base_dt + timedelta(seconds=50)).isoformat(),
                "end_time": (base_dt + timedelta(seconds=10)).isoformat(),
            },
        )
        _assert(st_inv_range == 400, "Inverted range start_time > end_time returns HTTP 400")

        # 5 & 6. Sorting (asc/desc) and stable tie-breaking
        print("\n[6] Sorting (asc/desc) & deterministic tie-breaking")
        st_s_asc, res_s_asc, _ = _call_api(
            "GET", "/aiops/logs", params={"sort_by": "timestamp_utc", "sort_order": "asc"}
        )
        st_s_desc, res_s_desc, _ = _call_api(
            "GET", "/aiops/logs", params={"sort_by": "timestamp_utc", "sort_order": "desc"}
        )
        # Seeded logs 3 (index 3, id=4) and 4 (index 4, id=5) share base_dt + 40s.
        asc_ids = [r["log_id"] for r in res_s_asc["logs"]]
        desc_ids = [r["log_id"] for r in res_s_desc["logs"]]
        _assert(
            st_s_asc == 200
            and asc_ids[0] == seeded_logs[0]["log_id"]
            and asc_ids.index(seeded_logs[3]["log_id"]) < asc_ids.index(seeded_logs[4]["log_id"]),
            "Ascending timestamp sort puts earliest first with deterministic id asc tie-breaker",
        )
        _assert(
            st_s_desc == 200
            and desc_ids[0] == seeded_logs[5]["log_id"]
            and desc_ids.index(seeded_logs[4]["log_id"]) < desc_ids.index(seeded_logs[3]["log_id"]),
            "Descending timestamp sort puts latest first with deterministic id desc tie-breaker",
        )

        # Severity rank sort (DEBUG < INFO < WARNING < ERROR < CRITICAL)
        st_sev_sort, res_sev_sort, _ = _call_api(
            "GET", "/aiops/logs", params={"sort_by": "severity", "sort_order": "desc"}
        )
        _assert(
            st_sev_sort == 200
            and res_sev_sort["logs"][0]["severity"] == "CRITICAL"
            and res_sev_sort["logs"][-1]["severity"] == "DEBUG",
            "Sorting by severity uses operational rank (CRITICAL first, DEBUG last)",
        )

        for field_name in ("ingested_at", "service", "status_code", "response_time_ms"):
            st_f_a, _, _ = _call_api("GET", "/aiops/logs", params={"sort_by": field_name, "sort_order": "asc"})
            st_f_d, _, _ = _call_api("GET", "/aiops/logs", params={"sort_by": field_name, "sort_order": "desc"})
            _assert(st_f_a == 200 and st_f_d == 200, f"Approved sort_by='{field_name}' succeeds in asc and desc")

        # 7. Pagination
        print("\n[7] Pagination metadata (limit, offset, total_count, log_count, has_more)")
        st_p1, res_p1, _ = _call_api("GET", "/aiops/logs", params={"limit": 2, "offset": 0})
        st_p2, res_p2, _ = _call_api("GET", "/aiops/logs", params={"limit": 2, "offset": 2})
        st_p3, res_p3, _ = _call_api("GET", "/aiops/logs", params={"limit": 2, "offset": 4})
        _assert(
            st_p1 == 200
            and res_p1["total_count"] == 6
            and res_p1["log_count"] == 2
            and res_p1["has_more"] is True
            and res_p1["max_limit"] == log_ingestion.MAX_LOG_QUERY_LIMIT
            and res_p2["has_more"] is True
            and res_p3["log_count"] == 2
            and res_p3["has_more"] is False,
            "Pagination across 3 pages returns accurate total_count, log_count, and has_more",
        )

        # 8. Empty results
        print("\n[8] Empty results handling")
        st_empty, res_empty, _ = _call_api(
            "GET", "/aiops/logs", params={"service": "nonexistent-service"}
        )
        _assert(
            st_empty == 200
            and res_empty["logs"] == []
            and res_empty["total_count"] == 0
            and res_empty["log_count"] == 0
            and res_empty["has_more"] is False,
            "Empty search result returns HTTP 200 with empty list and zero counts",
        )

        # 9. Invalid parameters
        print("\n[9] Invalid parameter validation")
        invalid_cases = [
            ({"severity": "FATAL_INVALID"}, 400, "Invalid severity rejected with 400"),
            ({"sort_by": "context"}, 400, "Unapproved sort_by rejected with 400"),
            ({"sort_order": "random"}, 400, "Invalid sort_order rejected with 400"),
            ({"start_time": "not-a-timestamp"}, 400, "Malformed start_time rejected with 400"),
            ({"end_time": "2026/99/99"}, 400, "Malformed end_time rejected with 400"),
            ({"request_id": "bad id!"}, 400, "Invalid request_id rejected with 400"),
            ({"limit": 0}, 422, "limit=0 rejected with 422"),
            ({"limit": 201}, 422, "limit>200 rejected with 422"),
            ({"offset": -1}, 422, "negative offset rejected with 422"),
            ({"offset": 10001}, 422, "offset>max_offset rejected with 422"),
        ]
        for bad_params, expected_status, label in invalid_cases:
            st_bad, _, _ = _call_api("GET", "/aiops/logs", params=bad_params)
            _assert(st_bad == expected_status, label, f"got {st_bad}")

        # 10-14. Incident-specific log retrieval, correlation metadata, reuse, refresh, duplicate prevention
        print("\n[10] Incident-specific log search, metadata, reuse, refresh & dedup")
        inc = incident_store.record_incident(
            path="/orders/",
            status_code=500,
            response_time_ms=2200.0,
            reconstruction_error=0.38,
            threshold=0.025899,
            per_feature_errors=[{"feature": "response_time_ms", "mse": 0.31}],
            request_id="req-inc-stage5-1",
        )
        inc_dt = datetime.fromisoformat(inc["timestamp_utc"])

        exact_log = log_ingestion.insert_log_record(
            message="Exact incident request error",
            service="orders-service",
            severity="ERROR",
            request_id="req-inc-stage5-1",
            path="/orders/",
            status_code=500,
            timestamp_utc=inc_dt - timedelta(seconds=1),
        )
        ep_log = log_ingestion.insert_log_record(
            message="Same endpoint warning near incident",
            service="orders-service",
            severity="WARNING",
            request_id="req-other-stage5",
            path="/orders/",
            status_code=200,
            timestamp_utc=inc_dt - timedelta(seconds=3),
        )
        prox_log = log_ingestion.insert_log_record(
            message="Nearby payment critical error",
            service="payments-service",
            severity="CRITICAL",
            request_id="req-pay-stage5",
            path="/payments/",
            status_code=503,
            timestamp_utc=inc_dt + timedelta(seconds=4),
        )

        # Pre-persist ONLY exact_log and ep_log via Stage 4 correlation before prox_log?
        # Here we pre-insert 2 links directly to verify reuse when refresh=False!
        Session = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
        with Session() as sess:
            sess.add_all([
                AiopsIncidentLogLink(
                    incident_id=inc["incident_id"],
                    log_id=exact_log["log_id"],
                    correlation_type="exact_request_id",
                    correlation_score=1.0,
                ),
                AiopsIncidentLogLink(
                    incident_id=inc["incident_id"],
                    log_id=ep_log["log_id"],
                    correlation_type="endpoint_time_window",
                    correlation_score=0.815,
                ),
            ])
            sess.commit()

        # First GET with refresh=False MUST reuse the 2 existing links (refreshed=False)
        st_inc_reuse, res_inc_reuse, _ = _call_api(
            "GET",
            f"/aiops/incidents/{inc['incident_id']}/logs",
            params={"refresh": "false"},
        )
        _assert(
            st_inc_reuse == 200
            and res_inc_reuse["refreshed"] is False
            and res_inc_reuse["total_count"] == 2
            and res_inc_reuse["incident_id"] == inc["incident_id"]
            and res_inc_reuse["request_id"] == "req-inc-stage5-1"
            and "NOT proven causal root causes" in res_inc_reuse["correlation_disclaimer"],
            "GET /aiops/incidents/{id}/logs reuses existing AiopsIncidentLogLink rows and preserves disclaimer",
        )
        c_logs = res_inc_reuse["correlated_logs"]
        _assert(
            c_logs[0]["correlation_type"] == "exact_request_id"
            and c_logs[0]["correlation_score"] == 1.0
            and c_logs[0]["is_heuristic"] is False
            and c_logs[0]["confidence_label"] == "Exact Request Match"
            and c_logs[1]["correlation_type"] == "endpoint_time_window"
            and c_logs[1]["is_heuristic"] is True
            and c_logs[1]["confidence_label"] == "Heuristic Endpoint & Time Match",
            "Correlation metadata (type, score, is_heuristic, confidence_label) preserved accurately",
        )

        # Correlation type filtering
        st_ct, res_ct, _ = _call_api(
            "GET",
            f"/aiops/incidents/{inc['incident_id']}/logs",
            params={"correlation_type": "exact_request_id"},
        )
        _assert(
            st_ct == 200
            and res_ct["total_count"] == 1
            and res_ct["correlated_logs"][0]["log_id"] == exact_log["log_id"],
            "correlation_type filter narrows incident logs accurately",
        )

        # Refresh=True discovers prox_log without duplicating exact_log / ep_log
        st_ref, res_ref, _ = _call_api(
            "GET",
            f"/aiops/incidents/{inc['incident_id']}/logs",
            params={"refresh": "true", "window_seconds": 30},
        )
        _assert(
            st_ref == 200
            and res_ref["refreshed"] is True
            and res_ref["total_count"] == 3
            and res_ref["correlated_logs"][2]["log_id"] == prox_log["log_id"]
            and res_ref["correlated_logs"][2]["correlation_type"] == "error_proximity"
            and res_ref["correlated_logs"][2]["is_heuristic"] is True,
            "refresh=true discovers new correlated log without dropping existing links",
        )

        # Repeat refresh=true to confirm zero duplicate AiopsIncidentLogLink rows
        st_ref2, res_ref2, _ = _call_api(
            "GET",
            f"/aiops/incidents/{inc['incident_id']}/logs",
            params={"refresh": "true"},
        )
        with Session() as sess:
            persisted_links = sess.execute(
                select(AiopsIncidentLogLink).where(
                    AiopsIncidentLogLink.incident_id == inc["incident_id"]
                )
            ).scalars().all()
        _assert(
            st_ref2 == 200 and res_ref2["total_count"] == 3 and len(persisted_links) == 3,
            "Repeated refresh creates zero duplicate AiopsIncidentLogLink rows",
        )

        # Concurrent refresh simulation with separate connections (file-backed SQLite)
        with tempfile.TemporaryDirectory() as conc_dir:
            conc_db = Path(conc_dir) / "concurrent_refresh.db"
            conc_engine = create_engine(
                f"sqlite:///{conc_db}",
                connect_args={"check_same_thread": False, "timeout": 15},
            )
            log_ingestion.configure_log_store(conc_engine)
            incident_store.configure_incident_store(conc_engine)
            try:
                log_ingestion.init_log_store()
                incident_store.init_incident_store()
                conc_inc = incident_store.record_incident(
                    path="/orders/",
                    status_code=500,
                    response_time_ms=1900.0,
                    reconstruction_error=0.33,
                    threshold=0.025899,
                    per_feature_errors=[{"feature": "response_time_ms", "mse": 0.28}],
                    request_id="req-conc-stage5",
                )
                conc_dt = datetime.fromisoformat(conc_inc["timestamp_utc"])
                log_ingestion.insert_log_record(
                    message="Concurrent correlation log 1",
                    service="orders-service",
                    severity="ERROR",
                    request_id="req-conc-stage5",
                    path="/orders/",
                    status_code=500,
                    timestamp_utc=conc_dt,
                )
                log_ingestion.insert_log_record(
                    message="Concurrent correlation log 2",
                    service="orders-service",
                    severity="WARNING",
                    path="/orders/",
                    timestamp_utc=conc_dt + timedelta(seconds=2),
                )

                async def _concurrent_refresh():
                    return await asyncio.gather(*[
                        _asgi_request(
                            "GET",
                            f"/aiops/incidents/{conc_inc['incident_id']}/logs",
                            params={"refresh": "true"},
                        )
                        for _ in range(4)
                    ])

                conc_inc_res = asyncio.run(_concurrent_refresh())
                with sessionmaker(bind=conc_engine)() as conc_sess:
                    conc_links = conc_sess.execute(
                        select(AiopsIncidentLogLink).where(
                            AiopsIncidentLogLink.incident_id == conc_inc["incident_id"]
                        )
                    ).scalars().all()
                _assert(
                    all(st == 200 and body["total_count"] == 2 for st, body, _ in conc_inc_res)
                    and len(conc_links) == 2,
                    "Concurrent incident log refreshes succeed cleanly with zero duplicate links",
                )
            finally:
                log_ingestion.configure_log_store(test_engine)
                incident_store.configure_incident_store(test_engine)
                log_ingestion.init_log_store()
                incident_store.init_incident_store()
                conc_engine.dispose()

        # Incident logs pagination + unknown / malformed incident validation
        st_inc_pg, res_inc_pg, _ = _call_api(
            "GET",
            f"/aiops/incidents/{inc['incident_id']}/logs",
            params={"limit": 2, "offset": 1},
        )
        _assert(
            st_inc_pg == 200
            and res_inc_pg["total_count"] == 3
            and res_inc_pg["log_count"] == 2
            and res_inc_pg["has_more"] is False,
            "Incident log pagination works accurately",
        )

        st_inc_404, _, _ = _call_api("GET", "/aiops/incidents/INC-UNKNOWN999/logs")
        _assert(st_inc_404 == 404, "Unknown incident_id returns HTTP 404")

        st_inc_400, _, _ = _call_api("GET", "/aiops/incidents/bad id!/logs")
        _assert(st_inc_400 == 400, "Malformed incident_id returns HTTP 400")

        st_ct_400, _, _ = _call_api(
            "GET",
            f"/aiops/incidents/{inc['incident_id']}/logs",
            params={"correlation_type": "causal_root_cause"},
        )
        _assert(st_ct_400 == 400, "Invalid correlation_type returns HTTP 400")

        # Auto-compute when incident exists with zero prior links
        inc_fresh = incident_store.record_incident(
            path="/orders/",
            status_code=500,
            response_time_ms=1800.0,
            reconstruction_error=0.29,
            threshold=0.025899,
            per_feature_errors=[{"feature": "response_time_ms", "mse": 0.25}],
            request_id="req-inc-stage5-1",
        )
        st_fresh, res_fresh, _ = _call_api(
            "GET",
            f"/aiops/incidents/{inc_fresh['incident_id']}/logs",
            params={"window_seconds": 60},
        )
        _assert(
            st_fresh == 200 and res_fresh["refreshed"] is True and res_fresh["total_count"] >= 1,
            "Incident with no prior links auto-computes and persists correlations on first GET",
        )

        # 15. Database failure handling (memory_fallback search & 503 for incident logs)
        print("\n[11] Database failure handling & memory_fallback search/sort/pagination")
        log_ingestion.clear_log_fallback()
        with patch(
            "app.log_ingestion._SessionLocal",
            side_effect=OperationalError("stmt", {}, Exception("postgresql://user:secret@host/db outage")),
        ):
            fb1 = log_ingestion.insert_log_record(
                message="Fallback timeout in orders",
                service="orders-service",
                severity="ERROR",
                request_id="req-fb-1",
                path="/orders/",
                status_code=500,
                response_time_ms=900.0,
                timestamp_utc=base_dt + timedelta(seconds=5),
            )
            fb2 = log_ingestion.insert_log_record(
                message="Fallback payment warning",
                service="payments-service",
                severity="WARNING",
                request_id="req-fb-2",
                path="/payments/",
                status_code=502,
                response_time_ms=400.0,
                timestamp_utc=base_dt + timedelta(seconds=15),
            )
            fb3 = log_ingestion.insert_log_record(
                message="Fallback timeout critical",
                service="orders-service",
                severity="CRITICAL",
                request_id="req-fb-3",
                path="/orders/",
                status_code=503,
                response_time_ms=1800.0,
                timestamp_utc=base_dt + timedelta(seconds=25),
            )
            _ = (fb1, fb2, fb3)

            st_fb_q, res_fb_q, _ = _call_api(
                "GET",
                "/aiops/logs",
                params={
                    "q": "timeout",
                    "service": "orders-service",
                    "start_time": (base_dt + timedelta(seconds=4)).isoformat(),
                    "end_time": (base_dt + timedelta(seconds=26)).isoformat(),
                    "sort_by": "severity",
                    "sort_order": "asc",
                    "limit": 1,
                    "offset": 0,
                },
            )
            _assert(
                st_fb_q == 200
                and res_fb_q["storage_mode"] == "memory_fallback"
                and res_fb_q["total_count"] == 2
                and res_fb_q["log_count"] == 1
                and res_fb_q["has_more"] is True
                and res_fb_q["logs"][0]["severity"] == "ERROR",
                "GET /aiops/logs filters, parses ISO timestamps, sorts, and paginates in memory_fallback",
            )

            st_inc_down, res_inc_down, _ = _call_api(
                "GET",
                f"/aiops/incidents/{inc['incident_id']}/logs",
            )
            down_str = json.dumps(res_inc_down)
            _assert(
                st_inc_down == 503 and "secret" not in down_str and "postgresql://" not in down_str,
                "GET /aiops/incidents/{id}/logs returns safe HTTP 503 on DB outage without leaking credentials",
            )

        # 16. SQL injection protection
        print("\n[12] SQL injection protection")
        sqli_payloads = [
            "' OR '1'='1",
            "'; DROP TABLE aiops_logs; --",
            "\" UNION SELECT * FROM aiops_incidents --",
        ]
        for payload in sqli_payloads:
            st_sqli_q, res_sqli_q, _ = _call_api("GET", "/aiops/logs", params={"q": payload})
            _assert(
                st_sqli_q == 200 and res_sqli_q["total_count"] == 0,
                f"SQLi payload in q treated safely as literal ({payload[:18]!r})",
            )
            st_sqli_svc, res_sqli_svc, _ = _call_api("GET", "/aiops/logs", params={"service": payload})
            _assert(
                st_sqli_svc == 200 and res_sqli_svc["total_count"] == 0,
                f"SQLi payload in service treated safely as bound param ({payload[:18]!r})",
            )
            st_sqli_rid, _, _ = _call_api("GET", "/aiops/logs", params={"request_id": payload})
            _assert(
                st_sqli_rid == 400,
                f"SQLi payload in request_id rejected with 400 ({payload[:18]!r})",
            )

        st_sqli_sort, _, _ = _call_api(
            "GET", "/aiops/logs", params={"sort_by": "timestamp_utc; DROP TABLE aiops_logs;--"}
        )
        _assert(st_sqli_sort == 400, "SQLi payload in sort_by rejected with HTTP 400")

        tables_after_sqli = set(inspect(test_engine).get_table_names())
        with Session() as sess:
            intact_count = len(sess.execute(select(AiopsLog)).scalars().all())
        _assert(
            "aiops_logs" in tables_after_sqli and intact_count >= 9,
            "aiops_logs table and rows remain completely intact after SQLi attempts",
        )

        # 17. Middleware exclusion from LSTM observations & X-Request-ID preservation
        print("\n[13] Middleware exclusion from LSTM observations & X-Request-ID propagation")
        anomaly_detection.reset_window()
        st_m1, _, hdr_m1 = _call_api(
            "GET", "/aiops/logs", headers={"X-Request-ID": "stage5-mw-trace-1"}
        )
        st_m2, _, hdr_m2 = _call_api(
            "GET",
            f"/aiops/incidents/{inc['incident_id']}/logs",
            headers={"X-Request-ID": "stage5-mw-trace-2"},
        )
        st_m3, _, hdr_m3 = _call_api(
            "GET",
            f"/aiops/incidents/{inc['incident_id']}",
            headers={"X-Request-ID": "stage5-mw-trace-3"},
        )
        _assert(
            st_m1 == 200 and st_m2 == 200 and st_m3 == 200
            and hdr_m1.get("x-request-id") == "stage5-mw-trace-1"
            and hdr_m2.get("x-request-id") == "stage5-mw-trace-2"
            and hdr_m3.get("x-request-id") == "stage5-mw-trace-3"
            and anomaly_detection.get_detector_status()["window_size"] == 0,
            "All /aiops/ endpoints excluded from LSTM observation window while preserving X-Request-ID",
        )

    finally:
        if saved_auth_enabled is None:
            os.environ.pop("AIOPS_AUTH_ENABLED", None)
        else:
            os.environ["AIOPS_AUTH_ENABLED"] = saved_auth_enabled
        anomaly_detection.reset_window()
        log_ingestion.clear_log_fallback()
        incident_store.clear_incident_history()
        log_ingestion.configure_log_store(None)
        incident_store.configure_incident_store(None)
        test_engine.dispose()

    print("\n" + "=" * 66)
    print(f"  RESULT: {_passed} passed, {_failed} failed")
    if _failed_names:
        print("  FAILED ASSERTIONS:")
        for failed_item in _failed_names:
            print(f"    - {failed_item}")
    print("=" * 66)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_tests())
