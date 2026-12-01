"""
ecommerce-demo/scripts/test_log_ingestion.py
==========================================
Stage 1 isolated storage tests for Phase 3 (Structured Cloud-Log Ingestion).

Safety:
* Uses an isolated in-memory SQLite database (StaticPool) and a temporary
  file-backed SQLite database for restart simulation.
* NEVER connects to, writes to, or modifies the live ecommerce_db.
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine, event, inspect
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.anomaly_detection as anomaly_detection
import app.database as app_db
import app.incident_store as incident_store
import app.log_ingestion as log_ingestion
from app.incident_models import (
    AiopsIncidentLogLink,
    AiopsIncidentRequest,
)
from app.main import app as fastapi_app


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
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    chunk_size: int = 65536,
) -> tuple[int, dict]:
    """Invoke the real FastAPI ASGI app in-process without needing httpx."""
    raw_headers = [(b"host", b"testserver"), (b"content-type", b"application/json")]
    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    chunks = [body[i : i + chunk_size] for i in range(0, len(body), chunk_size)] or [b""]
    chunk_iter = iter(chunks)

    async def receive():
        try:
            data = next(chunk_iter)
            return {"type": "http.request", "body": data, "more_body": False if data == chunks[-1] else True}
        except StopIteration:
            return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 500
    resp_chunks: list[bytes] = []

    async def send(message):
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
        elif message["type"] == "http.response.body":
            resp_chunks.append(message.get("body", b""))

    await fastapi_app(scope, receive, send)
    raw_resp = b"".join(resp_chunks).decode("utf-8")
    return status_code, json.loads(raw_resp) if raw_resp else {}


def _call_api(
    method: str,
    path: str,
    payload: object | None = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    chunk_size: int = 65536,
) -> tuple[int, dict]:
    body = raw_body if raw_body is not None else (
        json.dumps(payload).encode("utf-8") if payload is not None else b""
    )
    return asyncio.run(_asgi_request(method, path, body=body, headers=headers, chunk_size=chunk_size))


def run_tests() -> int:
    print("=" * 66)
    print("  STRUCTURED LOG INGESTION — STAGE 1 ISOLATED STORAGE TESTS")
    print("=" * 66)

    test_engine = _new_isolated_sqlite_engine()
    log_ingestion.configure_log_store(test_engine)
    incident_store.configure_incident_store(test_engine)
    log_ingestion.clear_log_fallback()
    incident_store.clear_incident_history()

    try:
        # 1. No production database access
        print("\n[1] Isolated database verification")
        _assert(
            log_ingestion._active_engine is not app_db.engine,
            "log_ingestion is NOT using production ecommerce_db engine",
        )
        _assert(
            incident_store._active_engine is not app_db.engine,
            "incident_store is NOT using production ecommerce_db engine",
        )

        # 2. New table creation
        print("\n[2] New AIOps table creation (checkfirst=True)")
        _assert(log_ingestion.init_log_store() is True, "init_log_store() succeeds")
        table_names = set(inspect(test_engine).get_table_names())
        expected_tables = {
            "aiops_incidents",
            "aiops_incident_events",
            "aiops_logs",
            "aiops_incident_requests",
            "aiops_incident_log_links",
        }
        _assert(
            expected_tables.issubset(table_names),
            "All 5 AIOps tables created under AiopsBase",
            f"Found: {sorted(table_names)}",
        )

        # 3. Existing incident models remain compatible
        print("\n[3] Compatibility with existing incident models")
        inc = incident_store.record_incident(
            path="/orders/",
            status_code=500,
            response_time_ms=420.0,
            reconstruction_error=0.31,
            threshold=0.025899,
            per_feature_errors=[{"feature": "status_other", "mse": 0.25}],
        )
        _assert(inc["persisted"] is True and inc["status"] == "Open", "Existing record_incident() works")
        ack = incident_store.update_incident_status(inc["incident_id"], "Acknowledged", "Stage 1 check")
        _assert(ack["status"] == "Acknowledged" and len(ack["events"]) == 2, "Existing incident lifecycle works")

        # 4. Log insertion and retrieval
        print("\n[4] Log insertion and newest-first retrieval")
        t1 = datetime.now(timezone.utc) - timedelta(seconds=10)
        t2 = datetime.now(timezone.utc)
        log1 = log_ingestion.insert_log_record(
            message="Order lookup slow",
            service="ecommerce-demo",
            severity="WARNING",
            source="ecommerce_app",
            event="slow_query",
            request_id="req-abc123",
            method="GET",
            path="/orders/",
            status_code=200,
            response_time_ms=410.5,
            timestamp_utc=t1,
        )
        log2 = log_ingestion.insert_log_record(
            message="Unhandled database timeout",
            service="ecommerce-demo",
            severity="ERROR",
            source="cloud_api",
            event="application_error",
            request_id="req-abc123",
            method="POST",
            path="/orders/",
            status_code=500,
            response_time_ms=5002.1,
            error_type="TimeoutError",
            context={"attempt": 1},
            timestamp_utc=t2,
        )
        _assert(log1["persisted"] is True and log1["storage_backend"] == "postgresql", "Log1 persisted=True")
        _assert(log2["log_id"].startswith("LOG-") and log2["log_id"] != log1["log_id"], "Unique LOG-* IDs generated")

        rows, total, mode = log_ingestion.fetch_logs(limit=10, offset=0)
        _assert(mode == "postgresql" and total == 2 and len(rows) == 2, "fetch_logs returns 2 persisted logs")
        _assert(rows[0]["log_id"] == log2["log_id"], "fetch_logs orders newest first")

        paged, paged_total, _ = log_ingestion.fetch_logs(limit=1, offset=1)
        _assert(paged_total == 2 and len(paged) == 1 and paged[0]["log_id"] == log1["log_id"], "fetch_logs pagination works")

        # 5. Foreign key integrity & transaction rollback
        print("\n[5] Foreign key relationships & transaction rollback")
        Session = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
        with Session() as session:
            req_map = AiopsIncidentRequest(
                incident_id=inc["incident_id"],
                request_id="req-abc123",
            )
            link = AiopsIncidentLogLink(
                incident_id=inc["incident_id"],
                log_id=log2["log_id"],
                correlation_type="exact_request_id",
                correlation_score=1.0,
            )
            session.add_all([req_map, link])
            session.commit()
            _assert(True, "Valid AiopsIncidentRequest and AiopsIncidentLogLink committed")

        with Session() as session:
            bad_map = AiopsIncidentRequest(
                incident_id="INC-DOESNOTEXIST",
                request_id="req-bad",
            )
            session.add(bad_map)
            try:
                session.commit()
                _assert(False, "Invalid FK triggers IntegrityError and rollback")
            except IntegrityError:
                session.rollback()
                _assert(True, "Invalid FK triggers IntegrityError and clean rollback")

        # 6. Persistence across simulated database restart
        print("\n[6] Persistence across simulated database restart")
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = Path(tmpdir) / "stage1_log_restart.db"
            engine_a = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
            log_ingestion.configure_log_store(engine_a)
            log_ingestion.init_log_store()
            saved = log_ingestion.insert_log_record(
                message="Persisted before restart",
                service="payment-worker",
                severity="ERROR",
                event="payment_failed",
            )
            engine_a.dispose()

            engine_b = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
            log_ingestion.configure_log_store(engine_b)
            reloaded, reloaded_total, reloaded_mode = log_ingestion.fetch_logs(limit=10)
            _assert(
                reloaded_mode == "postgresql"
                and reloaded_total == 1
                and reloaded[0]["log_id"] == saved["log_id"]
                and reloaded[0]["message"] == "Persisted before restart",
                "Logs persist across engine disposal / simulated restart",
            )
            engine_b.dispose()

        # Re-bind back to isolated in-memory engine for fallback test
        log_ingestion.configure_log_store(test_engine)

        # 7. Simulated SQLAlchemy OperationalError & bounded memory fallback (maxlen=500)
        print("\n[7] OperationalError fallback & bounded deque(maxlen=500)")
        log_ingestion.clear_log_fallback()
        with patch(
            "app.log_ingestion._SessionLocal",
            side_effect=OperationalError("stmt", {}, Exception("simulated db outage")),
        ):
            for idx in range(505):
                fb = log_ingestion.insert_log_record(
                    message=f"Fallback log #{idx}",
                    service="auth-service",
                    severity="WARNING",
                )
            _assert(fb["persisted"] is False, "Fallback log marked persisted=False")
            _assert(fb["storage_backend"] == "memory_fallback", "Fallback log marked storage_backend='memory_fallback'")
            _assert(
                log_ingestion.get_log_fallback_count() == log_ingestion.MAX_FALLBACK_LOGS == 500,
                "Fallback deque bounded at maxlen=500",
            )

            fb_rows, fb_total, fb_mode = log_ingestion.fetch_logs(limit=5)
            _assert(fb_mode == "memory_fallback" and fb_total == 500, "fetch_logs falls back to memory_fallback")
            _assert(fb_rows[0]["message"] == "Fallback log #504", "Newest fallback log retained first")

        # ------------------------------------------------------------------
        # STAGE 2 TESTS: Log Normalization & Secret/PII Redaction
        # ------------------------------------------------------------------

        # 8. Severity & Timestamp Normalization
        print("\n[8] Severity & UTC timestamp normalization")
        _assert(log_ingestion.normalize_severity("warn") == "WARNING", "warn -> WARNING")
        _assert(log_ingestion.normalize_severity("ERR") == "ERROR", "ERR -> ERROR")
        _assert(log_ingestion.normalize_severity("fatal") == "CRITICAL", "fatal -> CRITICAL")
        _assert(log_ingestion.normalize_severity("dbg") == "DEBUG", "dbg -> DEBUG")
        _assert(log_ingestion.normalize_severity("unknown_lvl") == "INFO", "unknown -> INFO fallback")

        ist_ts = log_ingestion.normalize_timestamp("2026-11-30T15:30:00+05:30")
        _assert(
            ist_ts.tzinfo == timezone.utc and ist_ts.hour == 10 and ist_ts.minute == 0,
            "Timezone-aware +05:30 converted to UTC",
        )
        naive_ts = log_ingestion.normalize_timestamp("2026-11-30 12:00:00")
        _assert(naive_ts.tzinfo == timezone.utc and naive_ts.hour == 12, "Naive timestamp normalized to UTC")
        epoch_ts = log_ingestion.normalize_timestamp(1700000000)
        _assert(epoch_ts.tzinfo == timezone.utc and epoch_ts.year == 2023, "Epoch timestamp normalized to UTC")
        fallback_ts = log_ingestion.normalize_timestamp("not-a-timestamp")
        _assert(fallback_ts.tzinfo == timezone.utc, "Invalid timestamp falls back safely to current UTC")
        missing_ts = log_ingestion.normalize_timestamp(None)
        _assert(missing_ts.tzinfo == timezone.utc, "Missing timestamp falls back safely to current UTC")

        # 9. Multi-Format Log Normalization
        print("\n[9] Multi-format log normalization (JSON, plain, key=value, Uvicorn, Python, Syslog)")
        json_norm = log_ingestion.normalize_log_entry({
            "timestamp": "2026-11-30T10:00:00Z",
            "level": "warn",
            "service_name": "checkout-svc",
            "endpoint": "/payments/?retry=1",
            "http_method": "post",
            "status": "502",
            "latency_ms": 1245.67,
            "correlation_id": "req-json-1",
            "trace_id": "trace-999",
            "msg": "Upstream gateway slow",
        })
        _assert(
            json_norm["severity"] == "WARNING"
            and json_norm["service"] == "checkout-svc"
            and json_norm["path"] == "/payments/"
            and json_norm["method"] == "POST"
            and json_norm["status_code"] == 502
            and json_norm["response_time_ms"] == 1245.67
            and json_norm["request_id"] == "req-json-1"
            and json_norm["trace_id"] == "trace-999",
            "Structured dict JSON log normalized accurately",
        )

        json_str_norm = log_ingestion.normalize_log_entry(
            '{"level":"error","service":"billing","path":"/orders/","status_code":500,"message":"DB failure"}'
        )
        _assert(
            json_str_norm["severity"] == "ERROR"
            and json_str_norm["service"] == "billing"
            and json_str_norm["status_code"] == 500,
            "JSON string log normalized accurately",
        )

        kv_norm = log_ingestion.normalize_log_entry(
            'timestamp=2026-11-30T11:00:00Z level=err service=inventory method=GET path=/products/ status=503 latency_ms=890.5 msg="Redis unavailable"'
        )
        _assert(
            kv_norm["severity"] == "ERROR"
            and kv_norm["service"] == "inventory"
            and kv_norm["method"] == "GET"
            and kv_norm["path"] == "/products/"
            and kv_norm["status_code"] == 503
            and kv_norm["response_time_ms"] == 890.5
            and "Redis unavailable" in kv_norm["message"],
            "key=value log normalized accurately",
        )

        uv_norm = log_ingestion.normalize_log_entry(
            'INFO:     127.0.0.1:54321 - "GET /products/ HTTP/1.1" 200 OK'
        )
        _assert(
            uv_norm["severity"] == "INFO"
            and uv_norm["method"] == "GET"
            and uv_norm["path"] == "/products/"
            and uv_norm["status_code"] == 200,
            "Uvicorn access log normalized accurately",
        )

        py_norm = log_ingestion.normalize_log_entry(
            "2026-11-30 21:10:05,123 ERROR [orders-worker] POST /orders/ failed status=500 latency=320.4ms"
        )
        _assert(
            py_norm["severity"] == "ERROR"
            and py_norm["service"] == "orders-worker"
            and py_norm["method"] == "POST"
            and py_norm["path"] == "/orders/"
            and py_norm["status_code"] == 500
            and py_norm["response_time_ms"] == 320.4,
            "Python standard log normalized accurately",
        )

        sys_norm = log_ingestion.normalize_log_entry(
            "<132>Nov 30 21:10:05 api-gateway[42]: WARNING GET /health status=200"
        )
        _assert(
            sys_norm["severity"] == "WARNING"
            and sys_norm["service"] == "api-gateway"
            and sys_norm["method"] == "GET"
            and sys_norm["path"] == "/health",
            "Syslog-style log normalized accurately",
        )

        plain_norm = log_ingestion.normalize_log_entry(
            "ERROR GET /payments/ status=504 upstream timeout after 5000ms"
        )
        _assert(
            plain_norm["severity"] == "ERROR"
            and plain_norm["method"] == "GET"
            and plain_norm["path"] == "/payments/"
            and plain_norm["status_code"] == 504,
            "Plain-text log preserves operational details",
        )

        # 10. Secret & PII Redaction Before Persistence
        print("\n[10] Secret & PII redaction (nested JSON, headers, JWT, cookies, DB URI, email/phone)")
        fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        secret_payload = {
            "level": "error",
            "service": "auth-gateway",
            "method": "POST",
            "path": "/users/login",
            "status_code": 401,
            "message": (
                f"Auth failed for user alice@example.com phone +1-555-234-5678 "
                f"Authorization: Bearer super_secret_token_123 "
                f"jwt={fake_jwt} Cookie: sessionid=xyz987 "
                f"db=postgresql://admin:Sup3rS3cret!@db.internal:5432/ecommerce_db "
                f"password=MySecretPass123 api_key=ak_live_998877"
            ),
            "context": {
                "headers": {
                    "Authorization": "Bearer nested_bearer_999",
                    "Set-Cookie": "sid=secret_cookie_val; HttpOnly",
                    "X-API-Key": "nested_api_key_abc",
                },
                "user": {
                    "email": "bob@example.org",
                    "phone_number": "555-987-6543",
                    "password": "nested_password_val",
                    "roles": ["customer", f"token={fake_jwt}"],
                },
                "safe_endpoint": "/users/login",
            },
        }

        persisted_sanitized = log_ingestion.ingest_normalized_log(secret_payload)
        _assert(persisted_sanitized["persisted"] is True, "Sanitized log persisted to isolated DB")

        # Retrieve from DB and confirm NO secret leaked into persisted record
        fetched_rows, _, _ = log_ingestion.fetch_logs(limit=5)
        db_record = next(r for r in fetched_rows if r["log_id"] == persisted_sanitized["log_id"])
        serialized_db_str = str(db_record)

        forbidden_secrets = [
            "alice@example.com",
            "bob@example.org",
            "555-234-5678",
            "555-987-6543",
            "super_secret_token_123",
            "nested_bearer_999",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "xyz987",
            "secret_cookie_val",
            "Sup3rS3cret!",
            "MySecretPass123",
            "nested_password_val",
            "ak_live_998877",
            "nested_api_key_abc",
        ]
        leaked = [s for s in forbidden_secrets if s in serialized_db_str]
        _assert(len(leaked) == 0, "Zero sensitive values reached persisted DB record", f"Leaked: {leaked}")
        _assert(
            db_record["path"] == "/users/login"
            and db_record["method"] == "POST"
            and db_record["status_code"] == 401
            and db_record["context"]["safe_endpoint"] == "/users/login",
            "Operational fields preserved after redaction",
        )
        _assert(
            db_record["context"]["headers"]["Authorization"] == "[REDACTED]"
            and db_record["context"]["headers"]["Set-Cookie"] == "[REDACTED]"
            and db_record["context"]["headers"]["X-API-Key"] == "[REDACTED]"
            and db_record["context"]["user"]["email"] == "[REDACTED_PII]"
            and db_record["context"]["user"]["password"] == "[REDACTED]",
            "Nested dict keys redacted cleanly",
        )

        # 11. Hardening regression tests (syslog integrity, multi-word secrets, error_type)
        print("\n[11] Review hardening regression tests")
        spoofed_syslog = log_ingestion.normalize_log_entry(
            "<132>Nov 30 21:10:05 api-gateway[42]: WARNING service=spoofed_svc timestamp_utc=1999-01-01T00:00:00Z status=502"
        )
        _assert(
            spoofed_syslog["service"] == "api-gateway"
            and spoofed_syslog["timestamp_utc"].year != 1999
            and spoofed_syslog["status_code"] == 502,
            "Syslog header service and timestamp cannot be overridden by body key=value",
        )

        multiword_sanitized = log_ingestion.sanitize_log_text(
            "token=abc def status=500 password=my secret pass GET /orders/ api_key=k1 k2, path=/health"
        )
        _assert(
            all(s not in multiword_sanitized for s in ("abc", "def", "my secret pass", "k1", "k2"))
            and "status=500" in multiword_sanitized
            and "GET /orders/" in multiword_sanitized
            and "path=/health" in multiword_sanitized,
            "Multi-word unquoted secrets redacted without consuming operational fields",
        )

        safe_err = log_ingestion.insert_log_record(
            message="DB timeout",
            error_type="TimeoutError",
        )
        leaky_err = log_ingestion.insert_log_record(
            message="Auth error",
            error_type="ValueError token=secret_err_tok_999",
        )
        _assert(safe_err["error_type"] == "TimeoutError", "Safe error_type preserved")
        _assert(
            "secret_err_tok_999" not in (leaky_err["error_type"] or "")
            and "ValueError" in (leaky_err["error_type"] or ""),
            "Sensitive data in error_type redacted before persistence",
        )

        # ------------------------------------------------------------------
        # STAGE 3 TESTS: Log Ingestion API (POST /aiops/logs/ingest)
        # ------------------------------------------------------------------

        # 12. Direct single-log, wrapped single-log, and mixed batch ingestion
        print("\n[12] POST /aiops/logs/ingest (direct, wrapped, and mixed batch)")
        anomaly_detection.reset_window()
        window_before = anomaly_detection.get_detector_status()["window_size"]

        st_direct, resp_direct = _call_api(
            "POST",
            "/aiops/logs/ingest",
            payload={
                "service": "checkout-api",
                "severity": "error",
                "method": "POST",
                "path": "/payments/",
                "status_code": 502,
                "response_time_ms": 1450.2,
                "message": "Gateway error with token=direct_secret_tok",
            },
        )
        _assert(
            st_direct == 200
            and resp_direct["received"] == 1
            and resp_direct["accepted"] == 1
            and resp_direct["persisted"] == 1
            and resp_direct["failed"] == 0
            and resp_direct["storage_backend"] == "sqlite"
            and len(resp_direct["log_ids"]) == 1,
            "Direct single-log ingestion succeeds and reports sqlite backend",
        )

        st_wrap, resp_wrap = _call_api(
            "POST",
            "/aiops/logs/ingest",
            payload={"log": "2026-12-01 10:00:00,000 WARNING [worker] Retrying order"},
        )
        _assert(
            st_wrap == 200 and resp_wrap["persisted"] == 1 and resp_wrap["storage_backend"] == "sqlite",
            "Wrapped raw string log ingestion succeeds",
        )

        st_batch, resp_batch = _call_api(
            "POST",
            "/aiops/logs/ingest",
            payload={
                "logs": [
                    {"service": "svc-a", "severity": "INFO", "message": "Structured dict log"},
                    '{"level":"warning","service":"svc-b","message":"JSON string log"}',
                    "level=error service=svc-c path=/orders/ status=500 msg=\"KV log\"",
                    'INFO:     127.0.0.1:50000 - "GET /products/ HTTP/1.1" 200 OK',
                ]
            },
        )
        _assert(
            st_batch == 200
            and resp_batch["received"] == 4
            and resp_batch["accepted"] == 4
            and resp_batch["persisted"] == 4
            and resp_batch["failed"] == 0
            and len(set(resp_batch["log_ids"])) == 4,
            "Mixed-format batch ingestion persists all 4 logs with unique IDs",
        )

        # Confirm /aiops/logs/ingest did NOT pollute LSTM observation window
        window_after = anomaly_detection.get_detector_status()["window_size"]
        _assert(
            window_before == window_after == 0,
            "POST /aiops/logs/ingest excluded from LSTM observation window",
        )

        # 13. Validation, empty/oversized batches, malformed JSON, 512 KB limit, and secret-safe 422
        print("\n[13] Payload limits, malformed JSON, and secret-safe 422 validation")
        st_empty, _ = _call_api("POST", "/aiops/logs/ingest", payload={"logs": []})
        _assert(st_empty == 422, "Empty batch rejected with HTTP 422")

        st_over_batch, _ = _call_api(
            "POST",
            "/aiops/logs/ingest",
            payload={"logs": [{"message": f"log {i}"} for i in range(101)]},
        )
        _assert(st_over_batch == 422, "Batch > 100 entries rejected with HTTP 422")

        st_bad_json, _ = _call_api("POST", "/aiops/logs/ingest", raw_body=b"{not valid json")
        _assert(st_bad_json == 400, "Malformed JSON rejected with HTTP 400")

        st_bad_type, resp_bad_type = _call_api(
            "POST",
            "/aiops/logs/ingest",
            payload={
                "status_code": "not-an-int",
                "message": "Invalid status with password=UltraSecretValidationPass",
                "Authorization": "Bearer secret_val_bearer_tok",
                "context": {"api_key": "secret_val_apikey_999"},
            },
        )
        _assert(st_bad_type == 422 and isinstance(resp_bad_type.get("detail"), list), "Invalid field type returns standard 422 detail list")
        resp_bad_str = json.dumps(resp_bad_type)
        _assert(
            all(s not in resp_bad_str for s in ("UltraSecretValidationPass", "secret_val_bearer_tok", "secret_val_apikey_999")),
            "Sanitized 422 validation response never echoes secrets",
        )

        # Negative Content-Length header -> HTTP 400
        st_neg_hdr, _ = _call_api(
            "POST",
            "/aiops/logs/ingest",
            payload={"message": "small"},
            headers={"content-length": "-5"},
        )
        _assert(st_neg_hdr == 400, "Negative Content-Length header returns HTTP 400")

        # 512 KB limit via Content-Length header
        st_413_hdr, _ = _call_api(
            "POST",
            "/aiops/logs/ingest",
            payload={"message": "small"},
            headers={"content-length": str(512 * 1024 + 1)},
        )
        _assert(st_413_hdr == 413, "Content-Length > 512 KB returns HTTP 413")

        # 512 KB limit via streaming chunked body without Content-Length
        oversized_bytes = b'{"message":"' + (b"x" * (512 * 1024 + 64)) + b'"}'
        st_413_stream, _ = _call_api(
            "POST",
            "/aiops/logs/ingest",
            raw_body=oversized_bytes,
            chunk_size=131072,
        )
        _assert(st_413_stream == 413, "Streaming body > 512 KB returns HTTP 413")

        # 14. Atomic rollback & record-level retry (IntegrityError on 1 bad item)
        print("\n[14] Atomic batch rollback & record-level retry without duplicates")
        # Force an IntegrityError on the batch commit by injecting a duplicate log_id on item 2
        dup_id = resp_direct["log_ids"][0]
        generated_ids = iter(["LOG-BATCHOK0001", dup_id, "LOG-BATCHOK0002"])
        with patch("app.log_ingestion._generate_log_id", side_effect=lambda: next(generated_ids)):
            retry_res = log_ingestion.ingest_log_batch([
                {"message": "Valid batch item 1"},
                {"message": "Duplicate ID item 2"},
                {"message": "Valid batch item 3"},
            ])
        _assert(
            retry_res["received"] == 3
            and retry_res["accepted"] == 3
            and retry_res["persisted"] == 2
            and retry_res["failed"] == 1
            and retry_res["storage_backend"] == "sqlite",
            "Batch rolled back on IntegrityError and retried valid records individually (persisted=2, failed=1)",
        )
        _assert(
            retry_res["log_ids"] == ["LOG-BATCHOK0001", "LOG-BATCHOK0002"]
            and dup_id not in retry_res["log_ids"],
            "Partial retry log_ids includes only successfully persisted IDs",
        )
        all_rows, _, _ = log_ingestion.fetch_logs(limit=50)
        ok_count = sum(1 for r in all_rows if r["log_id"] in ("LOG-BATCHOK0001", "LOG-BATCHOK0002"))
        _assert(ok_count == 2, "Zero duplicate records created during individual retry")

        # 15. Database outage via API -> memory_fallback & existing endpoint regression
        print("\n[15] API database outage fallback & health/status regression")
        log_ingestion.clear_log_fallback()
        with patch(
            "app.log_ingestion._SessionLocal",
            side_effect=OperationalError("stmt", {}, Exception("db outage")),
        ):
            st_outage, resp_outage = _call_api(
                "POST",
                "/aiops/logs/ingest",
                payload={"logs": [{"message": "Outage log 1"}, {"message": "Outage log 2"}]},
            )
            _assert(
                st_outage == 200
                and resp_outage["accepted"] == 2
                and resp_outage["persisted"] == 0
                and resp_outage["storage_backend"] == "memory_fallback"
                and len(resp_outage["log_ids"]) == 2
                and all(lid.startswith("LOG-") for lid in resp_outage["log_ids"])
                and log_ingestion.get_log_fallback_count() == 2,
                "DB outage falls back to bounded memory_fallback with fallback log_ids returned",
            )

        st_health, resp_health = _call_api("GET", "/health")
        st_status, resp_status = _call_api("GET", "/aiops/status")
        _assert(
            st_health == 200 and resp_health.get("status") == "healthy"
            and st_status == 200 and "saved_threshold" in resp_status,
            "Existing /health and /aiops/status endpoints remain operational",
        )

    finally:
        log_ingestion.clear_log_fallback()
        incident_store.clear_incident_history()
        log_ingestion.configure_log_store(None)
        incident_store.configure_incident_store(None)

    print("\n" + "=" * 66)
    print(f"  RESULT: {_passed} passed, {_failed} failed")
    print("=" * 66)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_tests())
