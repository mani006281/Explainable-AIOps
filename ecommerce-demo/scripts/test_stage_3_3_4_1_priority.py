"""
ecommerce-demo/scripts/test_stage_3_3_4_1_priority.py
=====================================================
Stage 3.3.4.1C isolated SQLite & ASGI verification suite for explainable
incident priority scoring and bounded sorting (`app.incident_store` and
`GET /aiops/incidents`).

Safety guarantees:
* Uses ONLY isolated temporary file-backed SQLite databases (WAL + NullPool + BEGIN IMMEDIATE).
* Installs a fail-closed SQLAlchemy `do_connect` guard on `app.database.engine`
  blocking any connection attempt to the real PostgreSQL database.
* Uses exclusively synthetic test credentials and dummy DSN strings.
* Restores all global store bindings, fallback buffers, detector window, and
  environment variables and removes temporary directories in `finally`.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from unittest.mock import patch
from urllib.parse import urlencode

from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.anomaly_detection as anomaly_detection
import app.auth as auth
import app.database as app_db
import app.incident_store as incident_store
import app.log_anomaly_pipeline as pipeline
import app.log_ingestion as log_ingestion
import app.main as app_main
from app.incident_models import (
    AiopsIncident,
    AiopsIncidentEvent,
    AiopsIncidentLogLink,
    AiopsIncidentRequest,
    AiopsLog,
)
from app.main import app as fastapi_app


_passed = 0
_failed = 0
_failed_names: list[str] = []

_SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE = "fake-isolated-test-only-stage3341-jwt-value-01"
_env_depth = 0
_FIXED_NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)


class _FixedDateTime(datetime):
    """Deterministic datetime subclass keeping isinstance(..., datetime) intact."""

    @classmethod
    def now(cls, tz=None):
        if tz is None:
            return _FIXED_NOW.replace(tzinfo=None)
        return _FIXED_NOW.astimezone(tz)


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


def _new_file_wal_engine(db_path: Path):
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 10},
        poolclass=NullPool,
    )

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_conn, _connection_record):
        dbapi_conn.isolation_level = None
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()

    @event.listens_for(engine, "begin")
    def _on_begin(conn):
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    return engine


@contextmanager
def _isolated_env_vars(overrides: dict[str, Optional[str]]):
    global _env_depth
    keys = set(overrides.keys()) | {
        "AIOPS_AUTH_ENABLED",
        "AIOPS_AUTH_SECRET",
        "AIOPS_AUTH_TOKEN_TTL_MINUTES",
        "AIOPS_CORS_ORIGINS",
        "APP_ENV",
        "AIOPS_AUTO_ANALYZE_LOGS",
    }
    saved = {k: os.environ.get(k) for k in keys}
    entered_depth = _env_depth
    _env_depth += 1
    try:
        if entered_depth == 0 and "APP_ENV" not in overrides:
            os.environ.pop("APP_ENV", None)
        for k, v in overrides.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        _env_depth -= 1
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@contextmanager
def _isolated_app_environment():
    """Bind all four AIOps stores to a temporary WAL SQLite DB and guard default_engine."""
    tmpdir = None
    engine = None
    pg_guard = None

    saved_auth_state = None
    saved_inc_state = None
    saved_log_state = None
    saved_pipe_state = None
    saved_inc_fb = None
    saved_log_fb = None
    saved_det_window = None
    main_latest_saved = False
    saved_main_latest = None

    try:
        @event.listens_for(app_db.engine, "do_connect")
        def _block_default_pg_connect(_dialect, _conn_rec, _cargs, _cparams):
            raise AssertionError(
                "FAIL-CLOSED GUARD: Attempted connection to app.database.engine."
            )

        pg_guard = _block_default_pg_connect
        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_stage3_3_4_1_")
        db_file = Path(tmpdir.name) / "stage3_3_4_1_isolated.db"
        engine = _new_file_wal_engine(db_file)

        with auth._db_lock:
            saved_auth_state = (auth._active_engine, auth._SessionLocal, auth._tables_initialized)
        with incident_store._db_lock:
            saved_inc_state = (
                incident_store._active_engine,
                incident_store._SessionLocal,
                incident_store._tables_initialized,
            )
        with log_ingestion._db_lock:
            saved_log_state = (
                log_ingestion._active_engine,
                log_ingestion._SessionLocal,
                log_ingestion._tables_initialized,
            )
        with pipeline._db_lock:
            saved_pipe_state = (
                pipeline._active_engine,
                pipeline._SessionLocal,
                pipeline._tables_initialized,
            )

        with incident_store._fallback_lock:
            saved_inc_fb = copy.deepcopy(list(incident_store._fallback_history))
        with log_ingestion._fallback_lock:
            saved_log_fb = copy.deepcopy(list(log_ingestion._log_fallback))
        with anomaly_detection._window_lock:
            saved_det_window = [copy.deepcopy(x) for x in anomaly_detection._window]
        saved_main_latest = copy.deepcopy(app_main._latest_detection_result)
        main_latest_saved = True

        auth.configure_auth_store(engine)
        incident_store.configure_incident_store(engine)
        log_ingestion.configure_log_store(engine)
        pipeline.configure_pipeline_store(engine)

        for store_name, store_mod in (
            ("auth", auth),
            ("incident_store", incident_store),
            ("log_ingestion", log_ingestion),
            ("pipeline", pipeline),
        ):
            with store_mod._db_lock:
                if (
                    store_mod._active_engine is not engine
                    or store_mod._active_engine is app_db.engine
                    or store_mod._active_engine.dialect.name != "sqlite"
                ):
                    raise RuntimeError(
                        f"Store {store_name} failed isolated SQLite binding check."
                    )

        incident_store.clear_incident_history()
        log_ingestion.clear_log_fallback()
        anomaly_detection.reset_window()
        app_main._latest_detection_result = None

        yield engine
    finally:
        try:
            stopped = pipeline.stop_pipeline_worker(timeout=5.0)
            worker_status = pipeline.get_pipeline_worker_status()
            if not (stopped and not worker_status["thread_alive"]):
                stopped = pipeline.stop_pipeline_worker(timeout=5.0)
                worker_status = pipeline.get_pipeline_worker_status()
            if not (stopped and not worker_status["thread_alive"]):
                raise RuntimeError(
                    f"Pipeline worker remained alive after bounded shutdown: {worker_status}"
                )

            try:
                if saved_auth_state is not None:
                    with auth._db_lock:
                        auth._active_engine, auth._SessionLocal, auth._tables_initialized = saved_auth_state
                if saved_inc_state is not None:
                    with incident_store._db_lock:
                        (
                            incident_store._active_engine,
                            incident_store._SessionLocal,
                            incident_store._tables_initialized,
                        ) = saved_inc_state
                if saved_log_state is not None:
                    with log_ingestion._db_lock:
                        (
                            log_ingestion._active_engine,
                            log_ingestion._SessionLocal,
                            log_ingestion._tables_initialized,
                        ) = saved_log_state
                if saved_pipe_state is not None:
                    with pipeline._db_lock:
                        (
                            pipeline._active_engine,
                            pipeline._SessionLocal,
                            pipeline._tables_initialized,
                        ) = saved_pipe_state

                if saved_inc_fb is not None:
                    with incident_store._fallback_lock:
                        incident_store._fallback_history.clear()
                        incident_store._fallback_history.extend(saved_inc_fb)
                if saved_log_fb is not None:
                    with log_ingestion._fallback_lock:
                        log_ingestion._log_fallback.clear()
                        log_ingestion._log_fallback.extend(saved_log_fb)
                if saved_det_window is not None:
                    with anomaly_detection._window_lock:
                        anomaly_detection._window.clear()
                        anomaly_detection._window.extend(saved_det_window)
                if main_latest_saved:
                    app_main._latest_detection_result = saved_main_latest
            finally:
                try:
                    if engine is not None:
                        engine.dispose()
                finally:
                    if tmpdir is not None:
                        try:
                            tmpdir.cleanup()
                        except OSError:
                            pass
        finally:
            if pg_guard is not None and event.contains(app_db.engine, "do_connect", pg_guard):
                event.remove(app_db.engine, "do_connect", pg_guard)


async def _asgi_request(
    method: str,
    path: str,
    *,
    params: list[tuple[str, Any]] | dict[str, Any] | None = None,
    query_string: str = "",
    json_body: Any = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any, dict[str, str]]:
    raw_headers = [(b"host", b"testserver")]
    if json_body is not None:
        raw_headers.append((b"content-type", b"application/json"))
    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    if query_string:
        qs_bytes = query_string.encode("latin-1")
    elif params is not None:
        qs_bytes = urlencode(params, doseq=True).encode("latin-1")
    else:
        qs_bytes = b""

    body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "root_path": "",
        "query_string": qs_bytes,
        "headers": raw_headers,
        "client": ("127.0.0.1", 50004),
        "server": ("testserver", 80),
    }

    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(message):
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = message["status"]
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await fastapi_app(scope, receive, send)
    raw = b"".join(chunks).decode("utf-8") if chunks else ""
    try:
        parsed = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        parsed = raw
    return status_code, parsed, resp_headers


async def _login_role_tokens() -> tuple[dict[str, str], str]:
    admin_u = auth.create_user("s3341_admin", "Stage3341 Admin", "Adm!nStage3341#Pass", "ADMIN")
    auth.create_user("s3341_analyst", "Stage3341 Analyst", "Ana!ystStage3341#Pass", "ANALYST")
    auth.create_user("s3341_viewer", "Stage3341 Viewer", "V!ewerStage3341#Pass", "VIEWER")
    key_obj = auth.generate_api_key("s3341-shipper", created_by=admin_u["user_id"])

    tokens: dict[str, str] = {}
    for role_name, uname, pw in (
        ("ADMIN", "s3341_admin", "Adm!nStage3341#Pass"),
        ("ANALYST", "s3341_analyst", "Ana!ystStage3341#Pass"),
        ("VIEWER", "s3341_viewer", "V!ewerStage3341#Pass"),
    ):
        st, body, _ = await _asgi_request(
            "POST",
            "/aiops/auth/login",
            json_body={"username": uname, "password": pw},
        )
        _assert(
            st == 200 and isinstance(body.get("access_token"), str),
            f"Auth login succeeds for {role_name}",
        )
        tokens[role_name] = body["access_token"]
    return tokens, key_obj["api_key"]


def _seed_sql_incident(
    session,
    *,
    incident_id: str,
    timestamp_utc: datetime,
    updated_at: Optional[datetime] = None,
    severity: str = "Medium",
    status: str = "Open",
    path: str = "/orders/",
    status_code: int = 500,
    response_time_ms: float = 1200.0,
    reconstruction_error: float = 0.05,
    threshold: float = 0.025,
    rca_summary: Optional[str] = None,
    response_action: Optional[str] = None,
    request_id: Optional[str] = None,
) -> None:
    eff_updated = updated_at if updated_at is not None else timestamp_utc
    inc = AiopsIncident(
        incident_id=incident_id,
        timestamp_utc=timestamp_utc,
        updated_at=eff_updated,
        severity=severity,
        path=path,
        status_code=status_code,
        response_time_ms=response_time_ms,
        reconstruction_error=reconstruction_error,
        threshold=threshold,
        top_contributing_features=incident_store.format_top_contributing_features(
            [{"feature": "is_http_error", "mse": 0.04}], top_n=3
        ),
        status=status,
        rca_summary=rca_summary,
        response_action=response_action,
    )
    evt = AiopsIncidentEvent(
        event_id=f"EVT-{incident_id[-8:]}",
        incident_id=incident_id,
        event_type="incident_created",
        previous_status=None,
        new_status=status,
        event_timestamp=timestamp_utc,
        description=f"Seeded {incident_id}",
    )
    session.add(inc)
    session.flush()
    session.add(evt)
    if request_id is not None:
        session.add(
            AiopsIncidentRequest(
                incident_id=incident_id,
                request_id=request_id,
                created_at=timestamp_utc,
            )
        )


def _factor_map(priority_payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        f["factor"]: f
        for f in priority_payload.get("priority_factors", [])
        if isinstance(f, dict) and "factor" in f
    }


def _base_incident(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "incident_id": "INC-UNIT-001",
        "timestamp_utc": (_FIXED_NOW - timedelta(minutes=15)).isoformat(),
        "updated_at": (_FIXED_NOW - timedelta(minutes=15)).isoformat(),
        "severity": "Low",
        "status": "Acknowledged",
        "path": "/orders/",
        "status_code": 200,
        "response_time_ms": 150.0,
        "reconstruction_error": 0.01,
        "threshold": 0.025,
        "rca_summary": "Root cause documented",
        "response_action": "Mitigation documented",
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Group 1: Severity & Lifecycle Scoring
# ---------------------------------------------------------------------------

def test_group_1_and_2_severity_and_lifecycle() -> None:
    print("\n[Group 1 & 2] Severity & Lifecycle Scoring")

    for sev_name, exp_pts in (
        ("Critical", 30),
        ("High", 22),
        ("Medium", 14),
        ("Low", 6),
    ):
        res = incident_store.compute_incident_priority(
            _base_incident(severity=sev_name),
            endpoint_24h_count=1,
            correlated_service_count=1,
            now_utc=_FIXED_NOW,
        )
        fmap = _factor_map(res)
        _assert(
            res.get("advisory_only") is True
            and fmap["severity"]["points"] == exp_pts
            and fmap["severity"]["status"] == "measured"
            and "severity" in res["evidence_available"],
            f"Severity '{sev_name}' contributes {exp_pts} points",
            f"got={fmap['severity']}",
        )

    for bad_label, bad_val in (
        ("missing_key", "__OMIT__"),
        ("none", None),
        ("empty", ""),
        ("unsupported", "Extreme"),
    ):
        inc = _base_incident()
        if bad_val == "__OMIT__":
            inc.pop("severity", None)
        else:
            inc["severity"] = bad_val
        res = incident_store.compute_incident_priority(
            inc, endpoint_24h_count=1, correlated_service_count=1, now_utc=_FIXED_NOW
        )
        fmap = _factor_map(res)
        _assert(
            fmap["severity"]["points"] == 0
            and fmap["severity"]["status"] == "missing"
            and "severity" in res["evidence_missing"],
            f"Invalid/missing severity ({bad_label}) recorded in evidence_missing",
        )

    for st_val, exp_pts in (("Open", 24), ("Acknowledged", 12), ("Resolved", 0)):
        res = incident_store.compute_incident_priority(
            _base_incident(status=st_val),
            endpoint_24h_count=1,
            correlated_service_count=1,
            now_utc=_FIXED_NOW,
        )
        fmap = _factor_map(res)
        _assert(
            fmap["lifecycle_status"]["points"] == exp_pts
            and fmap["lifecycle_status"]["status"] == "measured"
            and "lifecycle_status" in res["evidence_available"],
            f"Lifecycle '{st_val}' contributes {exp_pts} points",
        )

    res_resolved = incident_store.compute_incident_priority(
        _base_incident(severity="Critical", status="Resolved", reconstruction_error=0.25),
        endpoint_24h_count=10,
        correlated_service_count=3,
        now_utc=_FIXED_NOW,
    )
    fmap_res = _factor_map(res_resolved)
    _assert(
        res_resolved["priority_tier"] == "P4"
        and "resolved_dampening" in fmap_res
        and fmap_res["resolved_dampening"]["status"] == "applied"
        and res_resolved["priority_score"] <= 18,
        "Resolved incident receives dampening and remains tier P4",
        f"got={res_resolved}",
    )

    res_bad_st = incident_store.compute_incident_priority(
        _base_incident(status="Reopened"),
        endpoint_24h_count=1,
        correlated_service_count=1,
        now_utc=_FIXED_NOW,
    )
    _assert(
        "lifecycle_status" in res_bad_st["evidence_missing"],
        "Unsupported lifecycle status ('Reopened') recorded in evidence_missing",
    )


# ---------------------------------------------------------------------------
# Group 3: Anomaly Ratio Scoring
# ---------------------------------------------------------------------------

def test_group_3_anomaly_ratio() -> None:
    print("\n[Group 3] Anomaly Ratio Scoring")

    ratio_cases = [
        ("below_1", 0.01, 0.025, 0),
        ("equal_1", 0.025, 0.025, 0),
        ("ratio_1_5", 0.0375, 0.025, 3),
        ("ratio_2_5", 0.0625, 0.025, 6),
        ("ratio_5_0", 0.125, 0.025, 10),
        ("ratio_cap_14", 0.50, 0.025, 14),
    ]
    for label, err_v, thr_v, exp_pts in ratio_cases:
        res = incident_store.compute_incident_priority(
            _base_incident(reconstruction_error=err_v, threshold=thr_v),
            endpoint_24h_count=1,
            correlated_service_count=1,
            now_utc=_FIXED_NOW,
        )
        fmap = _factor_map(res)
        _assert(
            fmap["anomaly_ratio"]["points"] == exp_pts
            and fmap["anomaly_ratio"]["status"] == "measured"
            and "anomaly_ratio" in res["evidence_available"],
            f"Anomaly ratio {label} ({err_v}/{thr_v}) scores {exp_pts}",
            f"got={fmap['anomaly_ratio']}",
        )

    bad_ratio_cases = [
        ("missing_error", None, 0.025),
        ("missing_threshold", 0.05, None),
        ("zero_threshold", 0.05, 0.0),
        ("negative_threshold", 0.05, -0.025),
        ("negative_error", -0.01, 0.025),
        ("nan_error", float("nan"), 0.025),
        ("inf_error", float("inf"), 0.025),
        ("inf_threshold", 0.05, float("inf")),
        ("bool_error", True, 0.025),
    ]
    for label, err_v, thr_v in bad_ratio_cases:
        res = incident_store.compute_incident_priority(
            _base_incident(reconstruction_error=err_v, threshold=thr_v),
            endpoint_24h_count=1,
            correlated_service_count=1,
            now_utc=_FIXED_NOW,
        )
        fmap = _factor_map(res)
        _assert(
            fmap["anomaly_ratio"]["points"] == 0
            and fmap["anomaly_ratio"]["status"] == "missing"
            and "anomaly_ratio" in res["evidence_missing"],
            f"Invalid anomaly metric ({label}) marks anomaly_ratio missing with 0 points",
        )


# ---------------------------------------------------------------------------
# Group 4: Triage Documentation Scoring
# ---------------------------------------------------------------------------

def test_group_4_triage_gap() -> None:
    print("\n[Group 4] Triage Documentation Gap Scoring")

    secret_rca_phrase = "CONFIDENTIAL_RCA_TEXT_CHECK_99"
    secret_act_phrase = "CONFIDENTIAL_ACTION_TEXT_CHECK_88"

    cases = [
        ("neither_none", "Open", None, None, 10, "measured"),
        ("neither_whitespace", "Open", "   ", "\t", 10, "measured"),
        ("only_rca", "Open", secret_rca_phrase, None, 5, "measured"),
        ("only_action", "Acknowledged", None, secret_act_phrase, 5, "measured"),
        ("both_populated", "Open", secret_rca_phrase, secret_act_phrase, 0, "measured"),
        ("resolved_empty", "Resolved", None, None, 0, "not_applicable"),
    ]
    for label, st_val, rca_val, act_val, exp_pts, exp_status in cases:
        res = incident_store.compute_incident_priority(
            _base_incident(status=st_val, rca_summary=rca_val, response_action=act_val),
            endpoint_24h_count=1,
            correlated_service_count=1,
            now_utc=_FIXED_NOW,
        )
        fmap = _factor_map(res)
        dumped_reasons = json.dumps(res["priority_reasons"]) + json.dumps(res["priority_factors"])
        _assert(
            fmap["triage_gap"]["points"] == exp_pts
            and fmap["triage_gap"]["status"] == exp_status
            and secret_rca_phrase not in dumped_reasons
            and secret_act_phrase not in dumped_reasons,
            f"Triage gap ({label}) scores {exp_pts} ({exp_status}) without exposing RCA/action text",
            f"got={fmap['triage_gap']}",
        )

    inc_missing_keys = _base_incident(status="Open")
    inc_missing_keys.pop("rca_summary", None)
    res_missing = incident_store.compute_incident_priority(
        inc_missing_keys, endpoint_24h_count=1, correlated_service_count=1, now_utc=_FIXED_NOW
    )
    res_invalid_type = incident_store.compute_incident_priority(
        _base_incident(status="Open", rca_summary=123),
        endpoint_24h_count=1,
        correlated_service_count=1,
        now_utc=_FIXED_NOW,
    )
    _assert(
        _factor_map(res_missing)["triage_gap"]["status"] == "missing"
        and "triage_gap" in res_missing["evidence_missing"]
        and _factor_map(res_invalid_type)["triage_gap"]["status"] == "missing"
        and "triage_gap" in res_invalid_type["evidence_missing"],
        "Missing triage key or invalid non-string value reports triage_gap as missing",
    )


# ---------------------------------------------------------------------------
# Group 5 & 6: Endpoint Recurrence & Cross-Service Scoring
# ---------------------------------------------------------------------------

def test_group_5_and_6_recurrence_and_cross_service() -> None:
    print("\n[Group 5 & 6] Endpoint Recurrence & Cross-Service Scoring")

    for cnt, exp_pts in ((0, 0), (1, 0), (2, 3), (3, 3), (4, 6), (9, 6), (10, 8), (25, 8)):
        res = incident_store.compute_incident_priority(
            _base_incident(),
            endpoint_24h_count=cnt,
            correlated_service_count=1,
            now_utc=_FIXED_NOW,
        )
        fmap = _factor_map(res)
        _assert(
            fmap["endpoint_recurrence"]["points"] == exp_pts
            and fmap["endpoint_recurrence"]["status"] == "measured",
            f"Endpoint recurrence count={cnt} contributes {exp_pts}",
        )

    for bad_cnt in (None, -1, True):
        res = incident_store.compute_incident_priority(
            _base_incident(),
            endpoint_24h_count=bad_cnt,  # type: ignore[arg-type]
            correlated_service_count=1,
            now_utc=_FIXED_NOW,
        )
        _assert(
            _factor_map(res)["endpoint_recurrence"]["status"] == "missing"
            and "endpoint_recurrence" in res["evidence_missing"],
            f"Invalid/unavailable recurrence count ({bad_cnt!r}) marked missing",
        )

    for svc_cnt, exp_pts in ((1, 2), (2, 5), (3, 8), (6, 8)):
        res = incident_store.compute_incident_priority(
            _base_incident(),
            endpoint_24h_count=1,
            correlated_service_count=svc_cnt,
            now_utc=_FIXED_NOW,
        )
        fmap = _factor_map(res)
        _assert(
            fmap["cross_service_impact"]["points"] == exp_pts
            and fmap["cross_service_impact"]["status"] == "measured",
            f"Cross-service count={svc_cnt} contributes {exp_pts}",
        )

    for missing_svc in (None, 0, -2, False):
        res = incident_store.compute_incident_priority(
            _base_incident(),
            endpoint_24h_count=1,
            correlated_service_count=missing_svc,  # type: ignore[arg-type]
            now_utc=_FIXED_NOW,
        )
        fmap = _factor_map(res)
        _assert(
            fmap["cross_service_impact"]["points"] == 0
            and fmap["cross_service_impact"]["status"] == "missing"
            and "cross_service_impact" in res["evidence_missing"],
            f"Missing/zero service-link count ({missing_svc!r}) is NOT treated as single-service",
        )


# ---------------------------------------------------------------------------
# Group 7 & 8: Unresolved Age, Dampening & Priority Tiers
# ---------------------------------------------------------------------------

def test_group_7_and_8_age_dampening_and_tiers() -> None:
    print("\n[Group 7 & 8] Unresolved Age, Dampening & Priority Tiers")

    age_cases = [
        ("under_1h_zero", _FIXED_NOW, 1),
        ("under_1h_max", _FIXED_NOW - timedelta(minutes=59, seconds=59), 1),
        ("h1_exact", _FIXED_NOW - timedelta(hours=1), 3),
        ("h23_59", _FIXED_NOW - timedelta(hours=23, minutes=59), 3),
        ("d1_exact", _FIXED_NOW - timedelta(days=1), 4),
        ("d7_exact", _FIXED_NOW - timedelta(days=7), 4),
        ("over_7d", _FIXED_NOW - timedelta(days=7, seconds=1), 6),
    ]
    for label, ts_dt, exp_pts in age_cases:
        res_open = incident_store.compute_incident_priority(
            _base_incident(status="Open", timestamp_utc=ts_dt.isoformat()),
            endpoint_24h_count=1,
            correlated_service_count=1,
            now_utc=_FIXED_NOW,
        )
        res_ack = incident_store.compute_incident_priority(
            _base_incident(status="Acknowledged", timestamp_utc=ts_dt.isoformat()),
            endpoint_24h_count=1,
            correlated_service_count=1,
            now_utc=_FIXED_NOW,
        )
        _assert(
            _factor_map(res_open)["unresolved_age"]["points"] == exp_pts
            and _factor_map(res_ack)["unresolved_age"]["points"] == exp_pts,
            f"Age boundary {label} awards {exp_pts} points for Open and Acknowledged",
        )

    # Verify updated_at is NEVER used as a substitute for timestamp_utc age
    res_updated_recent = incident_store.compute_incident_priority(
        _base_incident(
            status="Open",
            timestamp_utc=(_FIXED_NOW - timedelta(days=10)).isoformat(),
            updated_at=(_FIXED_NOW - timedelta(seconds=5)).isoformat(),
        ),
        endpoint_24h_count=1,
        correlated_service_count=1,
        now_utc=_FIXED_NOW,
    )
    _assert(
        _factor_map(res_updated_recent)["unresolved_age"]["points"] == 6,
        "Unresolved age uses timestamp_utc (>7d -> 6) and never substitutes recent updated_at",
    )

    # Resolved incident receives zero age points
    res_resolved_old = incident_store.compute_incident_priority(
        _base_incident(
            status="Resolved",
            timestamp_utc=(_FIXED_NOW - timedelta(days=10)).isoformat(),
        ),
        endpoint_24h_count=1,
        correlated_service_count=1,
        now_utc=_FIXED_NOW,
    )
    _assert(
        _factor_map(res_resolved_old)["unresolved_age"]["points"] == 0
        and _factor_map(res_resolved_old)["unresolved_age"]["status"] == "not_applicable",
        "Resolved incident does not receive unresolved-age points",
    )

    # Future and invalid timestamps handled safely in evidence_missing
    for bad_ts_label, bad_ts in (
        ("future_ts", (_FIXED_NOW + timedelta(seconds=10)).isoformat()),
        ("invalid_ts", "not-a-valid-timestamp"),
        ("none_ts", None),
    ):
        res_bad_ts = incident_store.compute_incident_priority(
            _base_incident(status="Open", timestamp_utc=bad_ts),
            endpoint_24h_count=1,
            correlated_service_count=1,
            now_utc=_FIXED_NOW,
        )
        _assert(
            _factor_map(res_bad_ts)["unresolved_age"]["points"] == 0
            and _factor_map(res_bad_ts)["unresolved_age"]["status"] == "missing"
            and "unresolved_age" in res_bad_ts["evidence_missing"],
            f"Safe unresolved_age handling for {bad_ts_label}",
        )

    # Resolved dampening math & max cap (raw=60 -> round(12)=12; unresolved min=19 > resolved max)
    res_max_resolved = incident_store.compute_incident_priority(
        _base_incident(
            severity="Critical",
            status="Resolved",
            reconstruction_error=0.50,
            threshold=0.025,
            timestamp_utc=(_FIXED_NOW - timedelta(days=10)).isoformat(),
        ),
        endpoint_24h_count=10,
        correlated_service_count=3,
        now_utc=_FIXED_NOW,
    )
    res_min_unresolved = incident_store.compute_incident_priority(
        _base_incident(
            severity="Low",
            status="Acknowledged",
            reconstruction_error=0.01,
            threshold=0.025,
            rca_summary="done",
            response_action="done",
            timestamp_utc=(_FIXED_NOW - timedelta(minutes=5)).isoformat(),
        ),
        endpoint_24h_count=1,
        correlated_service_count=None,
        now_utc=_FIXED_NOW,
    )
    _assert(
        res_max_resolved["priority_score"] == 12
        and res_max_resolved["priority_tier"] == "P4"
        and res_min_unresolved["priority_score"] == 19
        and res_min_unresolved["priority_score"] > res_max_resolved["priority_score"],
        "Resolved dampening produces 12 (P4) and every valid unresolved incident (>=19) outranks resolved",
    )

    # Verify tier boundaries across P1 (80-100), P2 (55-79), P3 (30-54), P4 (0-29)
    tier_boundary_cases = [
        # Score 80 -> P1: Critical(30) + Open(24) + Ratio(14) + CompleteTriage(0) + Rec(6) + Svc(5) + Age<1h(1) = 80
        (
            "exact_80_P1",
            _base_incident(severity="Critical", status="Open", reconstruction_error=0.50, threshold=0.025),
            4, 2, 80, "P1",
        ),
        # Score 79 -> P2: Critical(30) + Open(24) + Ratio(14) + CompleteTriage(0) + Rec(6) + Svc(2) + Age1h(3) = 79
        (
            "exact_79_P2",
            _base_incident(
                severity="Critical", status="Open", reconstruction_error=0.50, threshold=0.025,
                timestamp_utc=(_FIXED_NOW - timedelta(hours=2)).isoformat(),
            ),
            4, 1, 79, "P2",
        ),
        # Score 55 -> P2: High(22) + Open(24) + Ratio(0) + PartialTriage(5) + Rec(3) + Svc(None) + Age<1h(1) = 55
        (
            "exact_55_P2",
            _base_incident(severity="High", status="Open", response_action=None),
            2, None, 55, "P2",
        ),
        # Score 54 -> P3: High(22) + Open(24) + Ratio(0) + CompleteTriage(0) + Rec(3) + Svc(2) + Age1h(3) = 54
        (
            "exact_54_P3",
            _base_incident(
                severity="High", status="Open",
                timestamp_utc=(_FIXED_NOW - timedelta(hours=2)).isoformat(),
            ),
            2, 1, 54, "P3",
        ),
        # Score 30 -> P3: Medium(14) + Acknowledged(12) + Ratio(0) + CompleteTriage(0) + Rec(3) + Svc(None) + Age<1h(1) = 30
        (
            "exact_30_P3",
            _base_incident(severity="Medium", status="Acknowledged"),
            2, None, 30, "P3",
        ),
        # Score 29 -> P4: Medium(14) + Acknowledged(12) + Ratio(0) + CompleteTriage(0) + Rec(0) + Svc(2) + Age<1h(1) = 29
        (
            "exact_29_P4",
            _base_incident(severity="Medium", status="Acknowledged"),
            1, 1, 29, "P4",
        ),
        # Score 0 -> P4: Missing all optional & required numeric metrics
        (
            "exact_0_P4",
            {"incident_id": "INC-EMPTY"},
            None, None, 0, "P4",
        ),
    ]
    for label, inc_obj, ep_c, svc_c, exp_score, exp_tier in tier_boundary_cases:
        res = incident_store.compute_incident_priority(
            inc_obj, endpoint_24h_count=ep_c, correlated_service_count=svc_c, now_utc=_FIXED_NOW
        )
        _assert(
            res["priority_score"] == exp_score
            and res["priority_tier"] == exp_tier
            and 0 <= res["priority_score"] <= 100,
            f"Tier boundary {label} -> score={exp_score}, tier={exp_tier}",
            f"got=({res['priority_score']}, {res['priority_tier']})",
        )

    # Verify _priority_tier_for_score cap at 18 when resolved raw is 100
    _assert(
        min(18, round(100 * 0.20)) == 18
        and incident_store._priority_tier_for_score(18) == "P4"
        and incident_store._priority_tier_for_score(100) == "P1",
        "Tier helper maps dampening cap 18 to P4 and 100 to P1",
    )


# ---------------------------------------------------------------------------
# Group 9: Recurrence Timestamp Boundaries (SQL & Fallback Parity)
# ---------------------------------------------------------------------------

def test_group_9_recurrence_timestamp_boundaries() -> None:
    print("\n[Group 9] Recurrence Timestamp Boundaries (SQL & Fallback Parity)")

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, _ = await _login_role_tokens()
                viewer_hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                target_path = "/orders/"
                ts_exact_24h = _FIXED_NOW - timedelta(hours=24)
                ts_just_older = _FIXED_NOW - timedelta(hours=24, seconds=1)
                ts_current = _FIXED_NOW - timedelta(minutes=5)
                ts_exact_now = _FIXED_NOW
                ts_future = _FIXED_NOW + timedelta(seconds=1)

                sql_specs = [
                    ("INC-REC-OLD24", ts_just_older, target_path),
                    ("INC-REC-EX24", ts_exact_24h, target_path),
                    ("INC-REC-CURR", ts_current, target_path),
                    ("INC-REC-NOW", ts_exact_now, target_path),
                    ("INC-REC-FUT", ts_future, target_path),
                    ("INC-REC-FUTONLY", ts_future, "/future-only/"),
                ]
                with SessionLocal() as sess:
                    for iid, ts_dt, pth in sql_specs:
                        _seed_sql_incident(sess, incident_id=iid, timestamp_utc=ts_dt, path=pth)
                    sess.commit()

                # Populate memory fallback identically + invalid/missing timestamp entries
                incident_store.clear_incident_history()
                with incident_store._fallback_lock:
                    for iid, ts_dt, pth in sql_specs:
                        incident_store._fallback_history.append(
                            {
                                "incident_id": iid,
                                "timestamp_utc": ts_dt.isoformat(),
                                "updated_at": ts_dt.isoformat(),
                                "severity": "Medium",
                                "status": "Open",
                                "path": pth,
                                "status_code": 500,
                                "response_time_ms": 1200.0,
                                "reconstruction_error": 0.05,
                                "threshold": 0.025,
                                "top_contributing_features": [],
                                "rca_summary": None,
                                "response_action": None,
                                "request_id": None,
                                "persisted": False,
                                "storage_backend": "memory_fallback",
                            }
                        )
                    # Add invalid and missing timestamps on target_path in fallback
                    for bad_iid, bad_ts in (
                        ("INC-REC-BADTS", "not-a-timestamp"),
                        ("INC-REC-MISSTS", None),
                    ):
                        incident_store._fallback_history.append(
                            {
                                "incident_id": bad_iid,
                                "timestamp_utc": bad_ts,
                                "severity": "Medium",
                                "status": "Open",
                                "path": target_path,
                                "status_code": 500,
                                "response_time_ms": 1200.0,
                                "reconstruction_error": 0.05,
                                "threshold": 0.025,
                                "rca_summary": None,
                                "response_action": None,
                            }
                        )

                # Observable API test with deterministic fixed clock
                with patch("app.incident_store.datetime", _FixedDateTime):
                    st_sql, body_sql, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents",
                        params={"sort_by": "priority", "limit": 25},
                        headers=viewer_hdr,
                    )
                    with patch(
                        "app.incident_store._SessionLocal",
                        side_effect=OperationalError("SELECT", {}, Exception("db unavailable")),
                    ):
                        st_fb, body_fb, _ = await _asgi_request(
                            "GET",
                            "/aiops/incidents",
                            params={"sort_by": "priority", "limit": 25},
                            headers=viewer_hdr,
                        )

                sql_by_id = {it["incident_id"]: it for it in body_sql.get("incidents", [])}
                fb_by_id = {it["incident_id"]: it for it in body_fb.get("incidents", [])}

                curr_sql_rec = _factor_map(sql_by_id["INC-REC-CURR"]["priority"])["endpoint_recurrence"]
                curr_fb_rec = _factor_map(fb_by_id["INC-REC-CURR"]["priority"])["endpoint_recurrence"]
                futonly_sql_rec = _factor_map(sql_by_id["INC-REC-FUTONLY"]["priority"])["endpoint_recurrence"]
                futonly_fb_rec = _factor_map(fb_by_id["INC-REC-FUTONLY"]["priority"])["endpoint_recurrence"]

                # Expected included on /orders/: EX24, CURR, NOW => 3 (pts=3). Excluded: OLD24, FUT, BADTS, MISSTS.
                _assert(
                    st_sql == 200
                    and st_fb == 200
                    and body_sql.get("storage_mode") == "postgresql"
                    and body_fb.get("storage_mode") == "memory_fallback"
                    and curr_sql_rec["raw_value"] == 3
                    and curr_sql_rec["points"] == 3
                    and curr_fb_rec["raw_value"] == 3
                    and curr_fb_rec["points"] == 3
                    and futonly_sql_rec["raw_value"] == 0
                    and futonly_sql_rec["points"] == 0
                    and futonly_fb_rec["raw_value"] == 0
                    and futonly_fb_rec["points"] == 0,
                    "SQL and fallback agree: [now-24h, now] counts exactly 3 occurrences (excluding >24h, future, invalid/missing)",
                    f"sql_curr={curr_sql_rec} fb_curr={curr_fb_rec} sql_fut={futonly_sql_rec} fb_fut={futonly_fb_rec}",
                )

                _assert(
                    "cross_service_impact" in fb_by_id["INC-REC-CURR"]["priority"]["evidence_missing"]
                    and body_fb["priority_coverage"]["partial_coverage"] is True
                    and body_fb["priority_coverage"]["is_complete"] is False,
                    "Fallback API query reports missing cross_service_impact and partial_coverage=True",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Group 6 Integration + Group 10: Sorting, API Behavior & RBAC
# ---------------------------------------------------------------------------

def test_group_10_api_sorting_and_rbac() -> None:
    print("\n[Group 10] API Sorting, Page-Only Enrichment & RBAC")

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, api_key = await _login_role_tokens()
                viewer_hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}
                analyst_hdr = {"Authorization": f"Bearer {tokens['ANALYST']}"}
                admin_hdr = {"Authorization": f"Bearer {tokens['ADMIN']}"}

                with SessionLocal() as sess:
                    # 1. Resolved Critical (newest) -> dampened to P4 despite high raw severity
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-API-001",
                        timestamp_utc=_FIXED_NOW - timedelta(minutes=1),
                        severity="Critical",
                        status="Resolved",
                        path="/resolved/",
                        reconstruction_error=0.30,
                        threshold=0.025,
                    )
                    # 2 & 3. Two identical-score Open Medium incidents at DIFFERENT timestamps for tie-break check
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-API-002",
                        timestamp_utc=_FIXED_NOW - timedelta(minutes=20),
                        severity="Medium",
                        status="Open",
                        path="/tie-a/",
                        reconstruction_error=0.025,
                        threshold=0.025,
                    )
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-API-003",
                        timestamp_utc=_FIXED_NOW - timedelta(minutes=10),
                        severity="Medium",
                        status="Open",
                        path="/tie-b/",
                        reconstruction_error=0.025,
                        threshold=0.025,
                    )
                    # 4. Two identical-score & identical-timestamp incidents -> incident_id/id tie-break
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-API-004",
                        timestamp_utc=_FIXED_NOW - timedelta(minutes=15),
                        severity="Low",
                        status="Acknowledged",
                        path="/tie-id-1/",
                        reconstruction_error=0.01,
                        threshold=0.025,
                        rca_summary="ok",
                        response_action="ok",
                    )
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-API-005",
                        timestamp_utc=_FIXED_NOW - timedelta(minutes=15),
                        severity="Low",
                        status="Acknowledged",
                        path="/tie-id-2/",
                        reconstruction_error=0.01,
                        threshold=0.025,
                        rca_summary="ok",
                        response_action="ok",
                    )
                    # 5. Highest priority Open Critical with 3 linked services via AiopsIncidentRequest + AiopsIncidentLogLink
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-API-006",
                        timestamp_utc=_FIXED_NOW - timedelta(minutes=30),
                        severity="Critical",
                        status="Open",
                        path="/checkout/",
                        reconstruction_error=0.30,
                        threshold=0.025,
                        request_id="req-api-multi-svc",
                    )
                    for log_idx, svc_name in enumerate(("auth-gateway", "orders-service", "payments-service"), start=1):
                        lid = f"LOG-API-SVC-{log_idx}"
                        sess.add(
                            AiopsLog(
                                log_id=lid,
                                timestamp_utc=_FIXED_NOW - timedelta(minutes=30),
                                ingested_at=_FIXED_NOW - timedelta(minutes=30),
                                source="cloud_api",
                                service=svc_name,
                                severity="ERROR",
                                request_id="req-api-multi-svc",
                                path="/checkout/",
                                status_code=500,
                                message=f"Failure in {svc_name}",
                            )
                        )
                        sess.flush()
                        if log_idx <= 2:
                            sess.add(
                                AiopsIncidentLogLink(
                                    incident_id="INC-API-006",
                                    log_id=lid,
                                    correlation_type="exact_request_id",
                                    correlation_score=1.0,
                                )
                            )
                    sess.commit()

                with patch("app.incident_store.datetime", _FixedDateTime):
                    # Default call preserves chronological ordering & omits per-incident priority
                    st_def, body_def, _ = await _asgi_request("GET", "/aiops/incidents", headers=viewer_hdr)
                    def_ids = [it["incident_id"] for it in body_def.get("incidents", [])]
                    _assert(
                        st_def == 200
                        and body_def.get("sort_by") == "timestamp_utc"
                        and body_def.get("priority_coverage", {}).get("requested") is False
                        and all("priority" not in it for it in body_def.get("incidents", []))
                        and def_ids[0] == "INC-API-001"
                        and def_ids[-1] == "INC-API-006",
                        "Default GET /aiops/incidents omits priority field and preserves newest-first order",
                        f"ids={def_ids}",
                    )

                    # Priority sorting: INC-API-006 (Critical Open 3-service) first; tie-breaks 003 before 002; 005 before 004; 001 Resolved last
                    st_pri, body_pri, _ = await _asgi_request(
                        "GET", "/aiops/incidents", params={"sort_by": "priority"}, headers=viewer_hdr
                    )
                    pri_items = body_pri.get("incidents", [])
                    pri_ids = [it["incident_id"] for it in pri_items]
                    pri_scores = [it["priority"]["priority_score"] for it in pri_items]
                    inc6_svc_factor = _factor_map(pri_items[0]["priority"])["cross_service_impact"]
                    _assert(
                        st_pri == 200
                        and body_pri.get("sort_by") == "priority"
                        and body_pri.get("priority_coverage", {}).get("scope") == "bounded_candidates"
                        and body_pri.get("priority_coverage", {}).get("is_complete") is True
                        and pri_ids == ["INC-API-006", "INC-API-003", "INC-API-002", "INC-API-005", "INC-API-004", "INC-API-001"]
                        and pri_scores == sorted(pri_scores, reverse=True)
                        and inc6_svc_factor["raw_value"] == 3
                        and inc6_svc_factor["points"] == 8,
                        "sort_by=priority orders globally with 3-service enrichment and deterministic timestamp/ID tie-breaking",
                        f"ids={pri_ids} scores={pri_scores}",
                    )

                    # include_priority=true with chronological sort evaluates ONLY the returned page
                    st_page, body_page, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents",
                        params={"include_priority": "true", "limit": 2, "offset": 0},
                        headers=viewer_hdr,
                    )
                    page_cov = body_page.get("priority_coverage") or {}
                    page_ids = [it["incident_id"] for it in body_page.get("incidents", [])]
                    _assert(
                        st_page == 200
                        and body_page.get("sort_by") == "timestamp_utc"
                        and page_ids == ["INC-API-001", "INC-API-003"]
                        and all("priority" in it for it in body_page.get("incidents", []))
                        and page_cov.get("scope") == "page_only"
                        and page_cov.get("evaluated_count") == 2
                        and page_cov.get("total_matching_count") == 6
                        and page_cov.get("is_complete") is False
                        and page_cov.get("partial_coverage") is True,
                        "include_priority=true enriches only the displayed chronological page (scope=page_only)",
                        f"cov={page_cov} ids={page_ids}",
                    )

                # Validation checks
                for bad_label, params, exp_code in (
                    ("unsupported_sort_by", {"sort_by": "severity"}, 400),
                    ("bogus_sort_by", {"sort_by": "unknown_field"}, 400),
                    ("bad_include_priority", {"include_priority": "notabool"}, 422),
                ):
                    st_bad, _, _ = await _asgi_request(
                        "GET", "/aiops/incidents", params=params, headers=viewer_hdr
                    )
                    _assert(st_bad == exp_code, f"Rejects {bad_label} with HTTP {exp_code}")

                st_nul_sort, _, _ = await _asgi_request(
                    "GET", "/aiops/incidents", query_string="sort_by=priority%00", headers=viewer_hdr
                )
                _assert(st_nul_sort == 400, "Rejects NUL byte in sort_by with HTTP 400")

                # RBAC checks
                st_unauth, _, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"sort_by": "priority"}
                )
                st_key, _, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents",
                    params={"sort_by": "priority"},
                    headers={"X-API-Key": api_key},
                )
                st_an, _, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"sort_by": "priority"}, headers=analyst_hdr
                )
                st_ad, _, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"sort_by": "priority"}, headers=admin_hdr
                )
                _assert(
                    st_unauth == 401
                    and st_key == 401
                    and st_an == 200
                    and st_ad == 200,
                    "RBAC enforces 401 for unauthenticated/API-key and 200 for VIEWER/ANALYST/ADMIN",
                    f"unauth={st_unauth} key={st_key} an={st_an} ad={st_ad}",
                )

                # M2: Corrupted SQLite timestamp_utc degrades cleanly in priority and chronological queries
                with SessionLocal() as sess:
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-API-CORRUPT-01",
                        timestamp_utc=_FIXED_NOW - timedelta(minutes=5),
                        severity="High",
                        status="Open",
                        path="/corrupt-priority/",
                        reconstruction_error=0.12,
                        threshold=0.025,
                    )
                    sess.flush()
                    sess.execute(
                        text(
                            "UPDATE aiops_incidents SET timestamp_utc = '0000-invalid-ts' "
                            "WHERE incident_id = 'INC-API-CORRUPT-01'"
                        )
                    )
                    sess.commit()

                with patch("app.incident_store.datetime", _FixedDateTime):
                    st_cp, body_cp, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents",
                        params={"sort_by": "priority", "limit": 20},
                        headers=viewer_hdr,
                    )
                    st_cc, body_cc, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents",
                        params={"include_priority": "true", "limit": 20},
                        headers=viewer_hdr,
                    )
                cp_map = {it["incident_id"]: it for it in body_cp.get("incidents", [])}
                cc_map = {it["incident_id"]: it for it in body_cc.get("incidents", [])}
                cp_item = cp_map.get("INC-API-CORRUPT-01") or {}
                cc_item = cc_map.get("INC-API-CORRUPT-01") or {}
                _assert(
                    st_cp == 200
                    and st_cc == 200
                    and "INC-API-CORRUPT-01" in cp_map
                    and "INC-API-CORRUPT-01" in cc_map
                    and cp_item.get("timestamp_utc") is None
                    and cc_item.get("timestamp_utc") is None
                    and "unresolved_age" in (cp_item.get("priority") or {}).get("evidence_missing", [])
                    and "unresolved_age" in (cc_item.get("priority") or {}).get("evidence_missing", [])
                    and body_cp.get("incidents", [])[0].get("incident_id") == "INC-API-006"
                    and body_cc.get("incidents", [])[0].get("incident_id") == "INC-API-001",
                    "Priority and chronological incident queries tolerate corrupted SQLite timestamp_utc without 500",
                    f"st={(st_cp, st_cc)} cp_item={cp_item}",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Group 11: Bounded Priority Candidate Evaluation (500 Cap)
# ---------------------------------------------------------------------------

def test_group_11_bounded_candidate_evaluation() -> None:
    print("\n[Group 11] Bounded Candidate Selection (500 Cap) & Pagination")

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, _ = await _login_role_tokens()
                viewer_hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                # Seed 510 incidents:
                # - Oldest 10 (idx 0..9): Critical + Open + high error ratio (would score higher than Medium!)
                # - Newest 500 (idx 10..509): Medium + Open (except 509 High so top priority inside 500 is clear)
                start_ts = _FIXED_NOW - timedelta(minutes=600)
                with SessionLocal() as sess:
                    inc_objs = []
                    evt_objs = []
                    for idx in range(510):
                        iid = f"INC-CAP-{idx:03d}"
                        ts_dt = start_ts + timedelta(minutes=idx)
                        is_old_crit = idx < 10
                        sev = "Critical" if is_old_crit else ("High" if idx == 509 else "Medium")
                        err = 0.40 if is_old_crit else (0.12 if idx == 509 else 0.03)
                        pth = "/old-crit/" if is_old_crit else f"/ep-{idx % 20}/"
                        inc_objs.append(
                            AiopsIncident(
                                incident_id=iid,
                                timestamp_utc=ts_dt,
                                updated_at=ts_dt,
                                severity=sev,
                                path=pth,
                                status_code=500,
                                response_time_ms=1200.0,
                                reconstruction_error=err,
                                threshold=0.025,
                                top_contributing_features=[],
                                status="Open",
                                rca_summary=None,
                                response_action=None,
                            )
                        )
                        evt_objs.append(
                            AiopsIncidentEvent(
                                event_id=f"EVT-CAP-{idx:03d}",
                                incident_id=iid,
                                event_type="incident_created",
                                previous_status=None,
                                new_status="Open",
                                event_timestamp=ts_dt,
                                description=f"Seed {iid}",
                            )
                        )
                    sess.add_all(inc_objs)
                    sess.flush()
                    sess.add_all(evt_objs)
                    sess.commit()

                with patch("app.incident_store.datetime", _FixedDateTime):
                    st_top, body_top, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents",
                        params={"sort_by": "priority", "limit": 25, "offset": 0},
                        headers=viewer_hdr,
                    )
                    st_top2, body_top2, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents",
                        params={"sort_by": "priority", "limit": 25, "offset": 0},
                        headers=viewer_hdr,
                    )
                    cov_top = body_top.get("priority_coverage") or {}
                    top_ids = [it["incident_id"] for it in body_top.get("incidents", [])]
                    top2_ids = [it["incident_id"] for it in body_top2.get("incidents", [])]

                    _assert(
                        st_top == 200
                        and st_top2 == 200
                        and body_top.get("total_count") == 510
                        and body_top.get("incident_count") == 25
                        and body_top.get("has_more") is True
                        and cov_top.get("max_candidates") == 500
                        and cov_top.get("evaluated_count") == 500
                        and cov_top.get("total_matching_count") == 510
                        and cov_top.get("is_complete") is False
                        and cov_top.get("partial_coverage") is True
                        and top_ids[0] == "INC-CAP-509"
                        and all(not iid.startswith("INC-CAP-00") for iid in top_ids)
                        and top_ids == top2_ids,
                        "500-candidate cap evaluates only newest 500 matching incidents with partial_coverage=True and deterministic ordering",
                        f"cov={cov_top} top_first={top_ids[0] if top_ids else None}",
                    )

                    # Pagination near and beyond the 500-candidate window
                    st_p5, body_p5, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents",
                        params={"sort_by": "priority", "limit": 100, "offset": 400},
                        headers=viewer_hdr,
                    )
                    st_beyond, body_beyond, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents",
                        params={"sort_by": "priority", "limit": 100, "offset": 500},
                        headers=viewer_hdr,
                    )
                    _assert(
                        st_p5 == 200
                        and body_p5.get("incident_count") == 100
                        and body_p5.get("total_count") == 510
                        and body_p5.get("has_more") is False
                        and st_beyond == 200
                        and body_beyond.get("incident_count") == 0
                        and body_beyond.get("incidents") == []
                        and body_beyond.get("total_count") == 510
                        and body_beyond.get("has_more") is False,
                        "Pagination stays strictly bounded to 500 evaluated candidates while keeping total_count=510",
                        f"p5=({body_p5.get('incident_count')},{body_p5.get('has_more')}) beyond=({body_beyond.get('incident_count')},{body_beyond.get('has_more')})",
                    )

                    # Filtering happens BEFORE 500-candidate selection: severity=Critical finds the 10 oldest incidents
                    st_filt, body_filt, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents",
                        params={"sort_by": "priority", "severity": "Critical", "limit": 25},
                        headers=viewer_hdr,
                    )
                    cov_filt = body_filt.get("priority_coverage") or {}
                    filt_ids = [it["incident_id"] for it in body_filt.get("incidents", [])]
                    _assert(
                        st_filt == 200
                        and body_filt.get("total_count") == 10
                        and body_filt.get("incident_count") == 10
                        and cov_filt.get("evaluated_count") == 10
                        and cov_filt.get("total_matching_count") == 10
                        and cov_filt.get("is_complete") is True
                        and cov_filt.get("partial_coverage") is False
                        and set(filt_ids) == {f"INC-CAP-{i:03d}" for i in range(10)},
                        "Filters apply BEFORE 500-candidate cap so matching older Critical incidents are evaluated completely",
                        f"cov={cov_filt}",
                    )

        asyncio.run(_run())


def main() -> int:
    print("=== Stage 3.3.4.1C Isolated Incident Priority Scoring & Sorting Tests ===")
    test_group_1_and_2_severity_and_lifecycle()
    test_group_3_anomaly_ratio()
    test_group_4_triage_gap()
    test_group_5_and_6_recurrence_and_cross_service()
    test_group_7_and_8_age_dampening_and_tiers()
    test_group_9_recurrence_timestamp_boundaries()
    test_group_10_api_sorting_and_rbac()
    test_group_11_bounded_candidate_evaluation()

    print(f"\nSummary: {_passed} passed, {_failed} failed")
    if _failed_names:
        print("Failed assertions:")
        for item in _failed_names:
            print(f"  - {item}")
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
