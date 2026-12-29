"""
ecommerce-demo/app/log_ingestion.py
===================================
Stage 1 + Stage 2: Persistent structured log storage, log normalization,
centralized secret/PII redaction, and degraded-mode fallback for the
Explainable AIOps platform.

Responsibilities:
* Stage 1:
  - Bind to the active PostgreSQL engine (or an isolated test engine).
  - Idempotently initialize AIOps tables (`create_all(..., checkfirst=True)`).
  - Insert and retrieve structured log records from `aiops_logs`.
  - Provide a thread-safe bounded in-memory fallback (`deque(maxlen=500)`)
    when PostgreSQL is unavailable.
* Stage 2:
  - Normalize structured JSON, JSON strings, key=value logs, Uvicorn/Python
    logs, syslog-style logs, and plain-text messages into a consistent schema.
  - Normalize timestamps to UTC (with documented fallback to current UTC).
  - Normalize severities to DEBUG, INFO, WARNING, ERROR, CRITICAL.
  - Redact secrets (passwords, API keys, tokens, Authorization/Bearer, JWTs,
    cookies, DB URIs) and PII (emails, phones, credit cards) BEFORE persistence.
"""

from __future__ import annotations

import json
import math
import re
import shlex
import threading
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Sequence, Union

from sqlalchemy import case, func, or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DataError, IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from app.database import engine as default_engine
from app.incident_models import (
    AiopsBase,
    AiopsIncident,
    AiopsIncidentLogLink,
    AiopsIncidentRequest,
    AiopsLog,
)
from app.logging.logger import get_logger


logger = get_logger()

MAX_FALLBACK_LOGS: int = 500
MAX_LOG_QUERY_LIMIT: int = 200
DEFAULT_LOG_QUERY_LIMIT: int = 50
MAX_LOG_QUERY_OFFSET: int = 10000
MAX_SEARCH_QUERY_LENGTH: int = 256
MAX_BATCH_INGEST_SIZE: int = 100
MAX_MESSAGE_LENGTH: int = 4096
MAX_CORRELATION_WINDOW_SECONDS: int = 3600
DEFAULT_SUMMARY_SERVICES_LIMIT: int = 20
MAX_SUMMARY_SERVICES_LIMIT: int = 50

_INCIDENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
_QUERY_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HTTP_METHOD_FILTER_PATTERN = re.compile(r"^[A-Z][A-Z0-9_-]{0,15}$")

_STATUS_CLASS_RANGES: dict[str, tuple[int, int]] = {
    "2xx": (200, 299),
    "3xx": (300, 399),
    "4xx": (400, 499),
    "5xx": (500, 599),
}

CORRELATION_DISCLAIMER: str = (
    "Correlated logs represent request-ID, endpoint, or temporal associations "
    "for investigation guidance, NOT proven causal root causes."
)

CORRELATION_METADATA: dict[str, tuple[bool, str]] = {
    "exact_request_id": (False, "Exact Request Match"),
    "endpoint_time_window": (True, "Heuristic Endpoint & Time Match"),
    "error_proximity": (True, "Heuristic Error Proximity"),
}
VALID_CORRELATION_TYPES: tuple[str, ...] = tuple(CORRELATION_METADATA.keys())

VALID_LOG_SEVERITIES: tuple[str, ...] = (
    "DEBUG",
    "INFO",
    "WARNING",
    "ERROR",
    "CRITICAL",
)

_LOG_SEVERITY_RANK: dict[str, int] = {
    "DEBUG": 1,
    "INFO": 2,
    "WARNING": 3,
    "ERROR": 4,
    "CRITICAL": 5,
}

VALID_SORT_FIELDS: tuple[str, ...] = (
    "timestamp_utc",
    "ingested_at",
    "severity",
    "service",
    "status_code",
    "response_time_ms",
)
VALID_SORT_ORDERS: tuple[str, ...] = ("asc", "desc")


class LogDatabaseError(RuntimeError):
    """Raised when the persistent log store cannot complete an explicit lookup."""

_SEVERITY_ALIASES: dict[str, str] = {
    "DEBUG": "DEBUG",
    "DBG": "DEBUG",
    "TRACE": "DEBUG",
    "INFO": "INFO",
    "INFORMATION": "INFO",
    "NOTICE": "INFO",
    "WARN": "WARNING",
    "WARNING": "WARNING",
    "ERR": "ERROR",
    "ERROR": "ERROR",
    "CRIT": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "FATAL": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERG": "CRITICAL",
    "EMERGENCY": "CRITICAL",
}

_SYSLOG_SEVERITY_MAP: dict[int, str] = {
    0: "CRITICAL",  # Emergency
    1: "CRITICAL",  # Alert
    2: "CRITICAL",  # Critical
    3: "ERROR",     # Error
    4: "WARNING",   # Warning
    5: "INFO",      # Notice
    6: "INFO",      # Informational
    7: "DEBUG",     # Debug
}

# ---------------------------------------------------------------------------
# Secret & PII Redaction Rules
# ---------------------------------------------------------------------------

_SECRET_KEY_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "token",
    "authorization",
    "set-cookie",
    "cookie",
    "session_id",
    "private_key",
    "secret_key",
    "ssn",
    "credit_card",
    "card_number",
    "cvv",
    "cvc",
)

_PII_KEY_TOKENS: tuple[str, ...] = (
    "email",
    "e-mail",
    "phone",
    "phone_number",
    "mobile",
)

_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\b"
)
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b((?:authorization\s*[:=]\s*)?(?:bearer|basic))\s+[A-Za-z0-9\-._~+/]+=*"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?i)\b(set-cookie|cookie)\s*([:=])\s*[^\r\n]+"
)
_DB_URI_CREDS_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^:/@\s]+:[^@\s]+@"
)
_KV_SECRET_RE = re.compile(
    r'(?i)\b(password|passwd|pwd|api_key|apikey|x-api-key|access_token|refresh_token|id_token|auth_token|token|secret|client_secret|secret_key)\s*([:=])\s*(?:"[^"]*"|\'[^\']*\'|.+?(?=\s+[A-Za-z0-9_.-]+\s*[:=]|\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/|[,;\r\n]|$))'
)
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_CARD_RE = re.compile(
    r"(?<!\d)(?:\d{4}[-\s]?){3}\d{1,7}(?!\d)"
)
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\d)|(?<!\d)\+\d{1,3}[-.\s]?\d{10}(?!\d)"
)

# ---------------------------------------------------------------------------
# Log Line Parsing Patterns
# ---------------------------------------------------------------------------

_UVICORN_ACCESS_RE = re.compile(
    r'^(?P<level>[A-Z]+):\s+\S+\s+-\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"\s+(?P<status>\d{3})\b'
)
_PYTHON_LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<level>[A-Za-z]+)\s+"
    r"(?:\[(?P<service>[^\]]+)\]\s+)?(?P<msg>.+)$"
)
_SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<service>[A-Za-z0-9_.-]+)(?:\[\d+\])?:\s*(?P<msg>.+)$"
)
_HTTP_INLINE_RE = re.compile(
    r"\b(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(?P<path>/[^\s\"']*)"
)
_STATUS_INLINE_RE = re.compile(r"\bstatus(?:_code)?[=:\s]+(?P<status>[1-5]\d{2})\b", re.IGNORECASE)
_LATENCY_INLINE_RE = re.compile(
    r"\b(?:response_time_ms|latency_ms|latency|duration_ms)[=:\s]+(?P<ms>\d+(?:\.\d+)?)\s*(?:ms)?\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Storage State
# ---------------------------------------------------------------------------

_log_fallback: deque[dict] = deque(maxlen=MAX_FALLBACK_LOGS)
_fallback_lock = threading.Lock()

_db_lock = threading.Lock()
_active_engine: Engine = default_engine
_SessionLocal = sessionmaker(
    bind=_active_engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)
_tables_initialized: bool = False


def configure_log_store(custom_engine: Optional[Engine] = None) -> None:
    """
    Bind the log store to a specific SQLAlchemy Engine.

    Used in tests to run against an isolated in-memory or temporary SQLite
    database without touching ecommerce_db.
    """
    global _active_engine, _SessionLocal, _tables_initialized
    with _db_lock:
        _active_engine = custom_engine or default_engine
        _SessionLocal = sessionmaker(
            bind=_active_engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
        _tables_initialized = False


def init_log_store() -> bool:
    """
    Idempotently create missing AIOps tables (`checkfirst=True`).
    Never executes ALTER, DROP, or DELETE on existing tables.
    """
    global _tables_initialized
    with _db_lock:
        if _tables_initialized:
            return True
        try:
            AiopsBase.metadata.create_all(bind=_active_engine, checkfirst=True)
            _tables_initialized = True
            return True
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to initialize persistent log tables",
                extra={
                    "event": "log_ingestion_db_init_error",
                    "context": {
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    },
                },
            )
            return False


def _ensure_tables_ready() -> bool:
    if _tables_initialized:
        return True
    return init_log_store()


def _generate_log_id() -> str:
    return f"LOG-{uuid.uuid4().hex[:12].upper()}"


def _get_storage_backend_name() -> str:
    """Return the active SQLAlchemy dialect name (e.g. 'postgresql' or 'sqlite')."""
    return str(_active_engine.dialect.name)


def _format_dt(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    return value.isoformat()


# ---------------------------------------------------------------------------
# Stage 2: Centralized Sanitization & Secret/PII Redaction
# ---------------------------------------------------------------------------

def sanitize_log_text(text: str) -> str:
    """
    Redact secrets, credentials, tokens, cookies, and PII from free-form text
    while preserving operational details (paths, methods, status codes, timings).
    """
    if not text:
        return ""

    cleaned = _DB_URI_CREDS_RE.sub(r"\1[REDACTED]@", text)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _AUTH_SCHEME_RE.sub(r"\1 [REDACTED]", cleaned)
    cleaned = _COOKIE_HEADER_RE.sub(r"\1\2 [REDACTED_COOKIE]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", cleaned)
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _CARD_RE.sub("[REDACTED_CARD]", cleaned)
    cleaned = _PHONE_RE.sub("[REDACTED_PHONE]", cleaned)

    if len(cleaned) > MAX_MESSAGE_LENGTH:
        cleaned = cleaned[:MAX_MESSAGE_LENGTH] + "...[TRUNCATED]"
    return cleaned


def _classify_key_sensitivity(key: str) -> Optional[str]:
    normalized = key.strip().lower().replace("-", "_")
    for token in _SECRET_KEY_TOKENS:
        if token in normalized:
            return "[REDACTED]"
    for token in _PII_KEY_TOKENS:
        if token in normalized:
            return "[REDACTED_PII]"
    return None


def sanitize_value(value: Any, *, _depth: int = 0) -> Any:
    """Recursively sanitize nested dicts, lists, and strings."""
    if _depth > 12:
        return "[TRUNCATED_DEPTH]"

    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            mask = _classify_key_sensitivity(key_str)
            if mask is not None:
                sanitized[key_str] = mask
            else:
                sanitized[key_str] = sanitize_value(v, _depth=_depth + 1)
        return sanitized

    if isinstance(value, list):
        return [sanitize_value(item, _depth=_depth + 1) for item in value]

    if isinstance(value, tuple):
        return [sanitize_value(item, _depth=_depth + 1) for item in value]

    if isinstance(value, str):
        return sanitize_log_text(value)

    if isinstance(value, (int, float, bool)) or value is None:
        return value

    return sanitize_log_text(str(value))


def sanitize_context(context: Optional[dict]) -> Optional[dict]:
    """Sanitize a structured context dictionary before persistence."""
    if context is None:
        return None
    if not isinstance(context, dict):
        return {"value": sanitize_value(context)}
    return sanitize_value(context)


# ---------------------------------------------------------------------------
# Stage 2: Log Normalization
# ---------------------------------------------------------------------------

def normalize_severity(raw_severity: Any) -> str:
    """Normalize arbitrary severity strings/ints to DEBUG/INFO/WARNING/ERROR/CRITICAL."""
    if raw_severity is None:
        return "INFO"
    if isinstance(raw_severity, int):
        return _SYSLOG_SEVERITY_MAP.get(raw_severity, "INFO")
    cleaned = str(raw_severity).strip().upper()
    return _SEVERITY_ALIASES.get(cleaned, "INFO")


def normalize_timestamp(raw_ts: Any) -> datetime:
    """
    Parse timestamps into timezone-aware UTC datetime.

    Supports datetime, Unix epoch (int/float), ISO-8601, Python logging
    (`YYYY-MM-DD HH:MM:SS,mmm`), and syslog (`Mmm DD HH:MM:SS`).
    Documented fallback: returns current UTC time if missing or unparseable.
    """
    if isinstance(raw_ts, datetime):
        if raw_ts.tzinfo is None:
            return raw_ts.replace(tzinfo=timezone.utc)
        return raw_ts.astimezone(timezone.utc)

    if isinstance(raw_ts, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw_ts), tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return datetime.now(timezone.utc)

    if isinstance(raw_ts, str):
        text = raw_ts.strip()
        if not text:
            return datetime.now(timezone.utc)

        # Numeric epoch string
        try:
            return datetime.fromtimestamp(float(text), tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            pass

        # Python logging comma milliseconds -> dot
        iso_candidate = text.replace(",", ".", 1)
        if iso_candidate.endswith("Z"):
            iso_candidate = iso_candidate[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(iso_candidate)
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            pass

        # Syslog timestamp: "Nov 30 21:10:05" (no year)
        try:
            current_year = datetime.now(timezone.utc).year
            parsed = datetime.strptime(f"{current_year} {text}", "%Y %b %d %H:%M:%S")
            return parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    return datetime.now(timezone.utc)


def _safe_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (ValueError, TypeError):
        return None


def _safe_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
        return round(num, 3)
    except (ValueError, TypeError):
        return None


def _parse_kv_pairs(line: str) -> dict[str, str]:
    """Parse key=value pairs from a log line safely."""
    pairs: dict[str, str] = {}
    try:
        tokens = shlex.split(line)
    except ValueError:
        tokens = line.split()

    for token in tokens:
        if "=" in token and not token.startswith("="):
            k, v = token.split("=", 1)
            if re.match(r"^[A-Za-z0-9_.-]+$", k):
                pairs[k] = v
    return pairs


def _normalize_dict_entry(
    data: dict[str, Any],
    *,
    default_source: str,
    default_service: str,
) -> dict[str, Any]:
    raw_ts = (
        data.get("timestamp_utc")
        or data.get("timestamp")
        or data.get("@timestamp")
        or data.get("ts")
        or data.get("time")
    )
    ts_utc = normalize_timestamp(raw_ts)

    raw_sev = (
        data.get("severity")
        or data.get("level")
        or data.get("lvl")
        or data.get("loglevel")
    )
    severity = normalize_severity(raw_sev)

    source = str(data.get("source") or default_source).strip()[:32] or default_source
    service = str(
        data.get("service") or data.get("service_name") or data.get("logger") or default_service
    ).strip()[:64] or default_service
    event = data.get("event")
    event_str = str(event).strip()[:64] if event is not None and str(event).strip() else None

    request_id_raw = (
        data.get("request_id")
        or data.get("x-request-id")
        or data.get("X-Request-ID")
        or data.get("correlation_id")
    )
    request_id = str(request_id_raw).strip()[:64] if request_id_raw else None

    trace_id_raw = data.get("trace_id")
    trace_id = str(trace_id_raw).strip()[:64] if trace_id_raw else None

    method_raw = data.get("method") or data.get("http_method")
    method = str(method_raw).strip().upper()[:16] if method_raw else None

    path_raw = data.get("path") or data.get("endpoint") or data.get("url_path") or data.get("route")
    path = str(path_raw).split("?")[0].strip()[:255] if path_raw else None

    status_code = _safe_int(data.get("status_code") if "status_code" in data else data.get("status"))
    response_time_ms = _safe_float(
        data.get("response_time_ms")
        if "response_time_ms" in data
        else (data.get("latency_ms") if "latency_ms" in data else data.get("duration_ms"))
    )
    error_type_raw = data.get("error_type") or data.get("exception_type")
    error_type = sanitize_log_text(str(error_type_raw).strip())[:128] if error_type_raw else None

    raw_msg = data.get("message") or data.get("msg") or data.get("detail") or ""
    message = sanitize_log_text(str(raw_msg)) if raw_msg else (event_str or "Log entry")

    known_keys = {
        "timestamp_utc", "timestamp", "@timestamp", "ts", "time",
        "severity", "level", "lvl", "loglevel", "source", "service",
        "service_name", "logger", "event", "request_id", "x-request-id",
        "X-Request-ID", "correlation_id", "trace_id", "method", "http_method",
        "path", "endpoint", "url_path", "route", "status_code", "status",
        "response_time_ms", "latency_ms", "duration_ms", "error_type",
        "exception_type", "message", "msg", "detail", "context",
    }

    ctx: dict[str, Any] = {}
    if isinstance(data.get("context"), dict):
        ctx.update(data["context"])
    for k, v in data.items():
        if k not in known_keys:
            ctx[k] = v
    if trace_id is not None:
        ctx["trace_id"] = trace_id

    sanitized_ctx = sanitize_context(ctx) if ctx else None

    return {
        "timestamp_utc": ts_utc,
        "source": source,
        "service": service,
        "severity": severity,
        "event": event_str,
        "request_id": request_id,
        "trace_id": trace_id,
        "method": method,
        "path": path,
        "status_code": status_code,
        "response_time_ms": response_time_ms,
        "error_type": error_type,
        "message": message,
        "context": sanitized_ctx,
    }


def normalize_log_entry(
    raw_entry: Any,
    *,
    default_source: str = "cloud_api",
    default_service: str = "ecommerce-demo",
) -> dict[str, Any]:
    """
    Normalize a structured dict, JSON string, key=value string, Uvicorn/Python
    log line, syslog line, or plain-text message into the canonical schema and
    redact all secrets/PII before returning.
    """
    if isinstance(raw_entry, dict):
        return _normalize_dict_entry(
            raw_entry,
            default_source=default_source,
            default_service=default_service,
        )

    raw_text = str(raw_entry or "").strip()
    if raw_text.startswith("{") and raw_text.endswith("}"):
        try:
            parsed_json = json.loads(raw_text)
            if isinstance(parsed_json, dict):
                return _normalize_dict_entry(
                    parsed_json,
                    default_source=default_source,
                    default_service=default_service,
                )
        except json.JSONDecodeError:
            pass

    # Uvicorn access log: INFO: 127.0.0.1:54321 - "GET /products/ HTTP/1.1" 200 OK
    uv_match = _UVICORN_ACCESS_RE.match(raw_text)
    if uv_match:
        return _normalize_dict_entry(
            {
                "severity": uv_match.group("level"),
                "service": default_service,
                "source": default_source,
                "event": "http_request",
                "method": uv_match.group("method"),
                "path": uv_match.group("path"),
                "status_code": int(uv_match.group("status")),
                "message": raw_text,
            },
            default_source=default_source,
            default_service=default_service,
        )

    # Python standard log: "2026-11-30 21:10:05,123 ERROR [svc] message"
    py_match = _PYTHON_LOG_RE.match(raw_text)
    if py_match:
        body = py_match.group("msg")
        extracted: dict[str, Any] = {
            "timestamp_utc": py_match.group("ts"),
            "severity": py_match.group("level"),
            "service": py_match.group("service") or default_service,
            "source": default_source,
            "message": body,
        }
        http_m = _HTTP_INLINE_RE.search(body)
        if http_m:
            extracted["method"] = http_m.group("method")
            extracted["path"] = http_m.group("path")
        status_m = _STATUS_INLINE_RE.search(body)
        if status_m:
            extracted["status_code"] = int(status_m.group("status"))
        lat_m = _LATENCY_INLINE_RE.search(body)
        if lat_m:
            extracted["response_time_ms"] = float(lat_m.group("ms"))
        return _normalize_dict_entry(
            extracted,
            default_source=default_source,
            default_service=default_service,
        )

    # Syslog-style: "<134>Nov 30 21:10:05 api-gateway[123]: WARNING ..."
    sys_match = _SYSLOG_RE.match(raw_text)
    if sys_match:
        body = sys_match.group("msg")
        kv = _parse_kv_pairs(body)
        pri_raw = sys_match.group("pri")
        sev_hint: Any = kv.get("level") or kv.get("severity")
        if not sev_hint:
            first_word = body.split(None, 1)[0].rstrip(":") if body else ""
            if first_word.upper() in _SEVERITY_ALIASES:
                sev_hint = first_word
            elif pri_raw is not None:
                sev_hint = int(pri_raw) % 8

        protected_syslog_keys = {
            "timestamp_utc", "timestamp", "@timestamp", "ts", "time",
            "service", "service_name", "logger", "source", "message", "msg",
        }
        safe_kv = {k: v for k, v in kv.items() if k.lower() not in protected_syslog_keys}
        extracted = {
            **safe_kv,
            "timestamp_utc": sys_match.group("ts"),
            "service": sys_match.group("service"),
            "severity": sev_hint,
            "source": default_source,
            "message": body,
        }
        http_m = _HTTP_INLINE_RE.search(body)
        if http_m and "path" not in extracted:
            extracted["method"] = http_m.group("method")
            extracted["path"] = http_m.group("path")
        return _normalize_dict_entry(
            extracted,
            default_source=default_source,
            default_service=default_service,
        )

    # key=value log lines
    kv_pairs = _parse_kv_pairs(raw_text)
    if len(kv_pairs) >= 2:
        if "message" not in kv_pairs and "msg" not in kv_pairs:
            kv_pairs["message"] = raw_text
        return _normalize_dict_entry(
            kv_pairs,
            default_source=default_source,
            default_service=default_service,
        )

    # Plain-text fallback
    plain_data: dict[str, Any] = {
        "source": default_source,
        "service": default_service,
        "message": raw_text or "Empty log message",
    }
    first_token = raw_text.split(None, 1)[0].rstrip(":") if raw_text else ""
    if first_token.upper() in _SEVERITY_ALIASES:
        plain_data["severity"] = first_token
    http_m = _HTTP_INLINE_RE.search(raw_text)
    if http_m:
        plain_data["method"] = http_m.group("method")
        plain_data["path"] = http_m.group("path")
    status_m = _STATUS_INLINE_RE.search(raw_text)
    if status_m:
        plain_data["status_code"] = int(status_m.group("status"))
    lat_m = _LATENCY_INLINE_RE.search(raw_text)
    if lat_m:
        plain_data["response_time_ms"] = float(lat_m.group("ms"))

    return _normalize_dict_entry(
        plain_data,
        default_source=default_source,
        default_service=default_service,
    )


# ---------------------------------------------------------------------------
# Serialization & Persistence
# ---------------------------------------------------------------------------

def _serialize_log(row: AiopsLog) -> dict:
    return {
        "log_id": row.log_id,
        "timestamp_utc": _format_dt(row.timestamp_utc),
        "ingested_at": _format_dt(row.ingested_at),
        "source": row.source,
        "service": row.service,
        "severity": row.severity,
        "event": row.event,
        "request_id": row.request_id,
        "method": row.method,
        "path": row.path,
        "status_code": row.status_code,
        "response_time_ms": row.response_time_ms,
        "error_type": row.error_type,
        "message": row.message,
        "context": row.context,
        "persisted": True,
        "storage_backend": "postgresql",
    }


def insert_log_record(
    *,
    message: str,
    service: str = "ecommerce-demo",
    severity: str = "INFO",
    source: str = "cloud_api",
    event: Optional[str] = None,
    request_id: Optional[str] = None,
    method: Optional[str] = None,
    path: Optional[str] = None,
    status_code: Optional[int] = None,
    response_time_ms: Optional[float] = None,
    error_type: Optional[str] = None,
    context: Optional[dict] = None,
    timestamp_utc: Optional[datetime] = None,
) -> dict:
    """
    Sanitize, normalize, and persist a structured log record into `aiops_logs`.

    Falls back to the bounded in-memory deque (`maxlen=500`) if PostgreSQL
    is unavailable, marking `persisted=False` and
    `storage_backend="memory_fallback"`.
    """
    now_utc = datetime.now(timezone.utc)
    event_ts = normalize_timestamp(timestamp_utc) if timestamp_utc is not None else now_utc
    norm_severity = normalize_severity(severity)
    clean_message = sanitize_log_text(str(message))
    clean_context = sanitize_context(context)
    clean_error_type = sanitize_log_text(str(error_type).strip())[:128] if error_type else None
    clean_path = str(path).split("?")[0].strip()[:255] if path else None
    clean_method = str(method).strip().upper()[:16] if method else None

    log_id = _generate_log_id()
    fallback_record = {
        "log_id": log_id,
        "timestamp_utc": event_ts.isoformat(),
        "ingested_at": now_utc.isoformat(),
        "source": source,
        "service": service,
        "severity": norm_severity,
        "event": event,
        "request_id": request_id,
        "method": clean_method,
        "path": clean_path,
        "status_code": status_code,
        "response_time_ms": response_time_ms,
        "error_type": clean_error_type,
        "message": clean_message,
        "context": clean_context,
        "persisted": False,
        "storage_backend": "memory_fallback",
    }

    if _ensure_tables_ready():
        try:
            row = AiopsLog(
                log_id=log_id,
                timestamp_utc=event_ts,
                ingested_at=now_utc,
                source=source,
                service=service,
                severity=norm_severity,
                event=event,
                request_id=request_id,
                method=clean_method,
                path=clean_path,
                status_code=status_code,
                response_time_ms=response_time_ms,
                error_type=clean_error_type,
                message=clean_message,
                context=clean_context,
            )
            with _SessionLocal() as session:
                session.add(row)
                session.commit()
                session.refresh(row)
            return _serialize_log(row)
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to persist log record; using in-memory fallback",
                extra={
                    "event": "log_ingestion_db_write_error",
                    "context": {
                        "log_id": log_id,
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    },
                },
            )

    with _fallback_lock:
        _log_fallback.append(fallback_record)

    return fallback_record


def ingest_normalized_log(
    raw_entry: Any,
    *,
    default_source: str = "cloud_api",
    default_service: str = "ecommerce-demo",
) -> dict:
    """
    Normalize, redact, and persist an arbitrary raw log entry (dict or string).
    """
    normalized = normalize_log_entry(
        raw_entry,
        default_source=default_source,
        default_service=default_service,
    )
    return insert_log_record(
        message=normalized["message"],
        service=normalized["service"],
        severity=normalized["severity"],
        source=normalized["source"],
        event=normalized["event"],
        request_id=normalized["request_id"],
        method=normalized["method"],
        path=normalized["path"],
        status_code=normalized["status_code"],
        response_time_ms=normalized["response_time_ms"],
        error_type=normalized["error_type"],
        context=normalized["context"],
        timestamp_utc=normalized["timestamp_utc"],
    )


def _build_orm_and_fallback(
    normalized: dict[str, Any],
    *,
    log_id: str,
    ingested_at: datetime,
) -> tuple[AiopsLog, dict[str, Any]]:
    row = AiopsLog(
        log_id=log_id,
        timestamp_utc=normalized["timestamp_utc"],
        ingested_at=ingested_at,
        source=normalized["source"],
        service=normalized["service"],
        severity=normalized["severity"],
        event=normalized["event"],
        request_id=normalized["request_id"],
        method=normalized["method"],
        path=normalized["path"],
        status_code=normalized["status_code"],
        response_time_ms=normalized["response_time_ms"],
        error_type=normalized["error_type"],
        message=normalized["message"],
        context=normalized["context"],
    )
    fallback = {
        "log_id": log_id,
        "timestamp_utc": normalized["timestamp_utc"].isoformat(),
        "ingested_at": ingested_at.isoformat(),
        "source": normalized["source"],
        "service": normalized["service"],
        "severity": normalized["severity"],
        "event": normalized["event"],
        "request_id": normalized["request_id"],
        "method": normalized["method"],
        "path": normalized["path"],
        "status_code": normalized["status_code"],
        "response_time_ms": normalized["response_time_ms"],
        "error_type": normalized["error_type"],
        "message": normalized["message"],
        "context": normalized["context"],
        "persisted": False,
        "storage_backend": "memory_fallback",
    }
    return row, fallback


def ingest_log_batch(
    entries: list[Any],
    *,
    default_source: str = "cloud_api",
    default_service: str = "ecommerce-demo",
) -> dict[str, Any]:
    """
    Normalize, redact, and persist a batch of 1..100 log entries.

    Transaction & Retry Semantics:
    * Assigns one unique `log_id` per accepted entry before DB writes.
    * Executes one atomic batch transaction (`session.add_all()` + `commit()`).
    * Rolls back completely if the batch fails.
    * On `OperationalError` (DB outage), does NOT retry per-record; routes all
      accepted records to the bounded `deque(maxlen=500)` fallback.
    * On record-level `(IntegrityError, DataError)`, retries each record
      individually using its same `log_id` (zero duplicates).
    """
    if not isinstance(entries, list):
        raise ValueError("Batch entries must be a list.")
    received = len(entries)
    if received == 0:
        raise ValueError("Batch must contain at least 1 log entry.")
    if received > MAX_BATCH_INGEST_SIZE:
        raise ValueError(f"Batch size {received} exceeds maximum of {MAX_BATCH_INGEST_SIZE}.")

    now_utc = datetime.now(timezone.utc)
    prepared_items: list[tuple[dict[str, Any], str, dict[str, Any]]] = []
    failed_count = 0

    for entry in entries:
        if not isinstance(entry, (dict, str)):
            failed_count += 1
            continue
        if isinstance(entry, str) and not entry.strip():
            failed_count += 1
            continue
        if isinstance(entry, dict) and not entry:
            failed_count += 1
            continue

        try:
            normalized = normalize_log_entry(
                entry,
                default_source=default_source,
                default_service=default_service,
            )
            log_id = _generate_log_id()
            _, fallback_dict = _build_orm_and_fallback(
                normalized, log_id=log_id, ingested_at=now_utc
            )
            prepared_items.append((normalized, log_id, fallback_dict))
        except Exception:
            failed_count += 1

    accepted = len(prepared_items)
    log_ids = [item[1] for item in prepared_items]

    if accepted == 0:
        return {
            "received": received,
            "accepted": 0,
            "persisted": 0,
            "failed": failed_count,
            "storage_backend": _get_storage_backend_name(),
            "log_ids": [],
        }

    if _ensure_tables_ready():
        orm_rows = [
            _build_orm_and_fallback(norm, log_id=lid, ingested_at=now_utc)[0]
            for norm, lid, _ in prepared_items
        ]
        try:
            with _SessionLocal() as session:
                session.add_all(orm_rows)
                session.commit()
            return {
                "received": received,
                "accepted": accepted,
                "persisted": accepted,
                "failed": failed_count,
                "storage_backend": _get_storage_backend_name(),
                "log_ids": log_ids,
            }
        except OperationalError as exc:
            logger.error(
                "AIOps: Database unavailable during batch log ingestion; using memory fallback",
                extra={
                    "event": "log_ingestion_db_write_error",
                    "context": {
                        "batch_size": accepted,
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    },
                },
            )
        except (IntegrityError, DataError) as exc:
            logger.warning(
                "AIOps: Record-level error in batch log ingestion; retrying individually after rollback",
                extra={
                    "event": "log_ingestion_batch_retry",
                    "context": {
                        "batch_size": accepted,
                        "error_type": type(exc).__name__,
                    },
                },
            )
            persisted_count = 0
            used_fallback = False
            stored_log_ids: list[str] = []
            for norm, lid, fb_dict in prepared_items:
                item_row, _ = _build_orm_and_fallback(norm, log_id=lid, ingested_at=now_utc)
                try:
                    with _SessionLocal() as item_session:
                        item_session.add(item_row)
                        item_session.commit()
                    persisted_count += 1
                    stored_log_ids.append(lid)
                except (IntegrityError, DataError):
                    failed_count += 1
                except OperationalError:
                    used_fallback = True
                    with _fallback_lock:
                        _log_fallback.append(fb_dict)
                    stored_log_ids.append(lid)
                except SQLAlchemyError:
                    failed_count += 1

            backend_label = (
                _get_storage_backend_name()
                if persisted_count > 0
                else ("memory_fallback" if used_fallback else _get_storage_backend_name())
            )
            return {
                "received": received,
                "accepted": accepted,
                "persisted": persisted_count,
                "failed": failed_count,
                "storage_backend": backend_label,
                "log_ids": stored_log_ids,
            }
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Unexpected DB error during batch log ingestion; using memory fallback",
                extra={
                    "event": "log_ingestion_db_write_error",
                    "context": {
                        "batch_size": accepted,
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    },
                },
            )

    with _fallback_lock:
        for _, _, fb_dict in prepared_items:
            _log_fallback.append(fb_dict)

    return {
        "received": received,
        "accepted": accepted,
        "persisted": 0,
        "failed": failed_count,
        "storage_backend": "memory_fallback",
        "log_ids": log_ids,
    }


def fetch_logs(
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[dict], int, str]:
    """
    Retrieve logs newest-first from `aiops_logs` with bounded pagination.

    Returns `(records, total_count, storage_mode)`.
    Falls back to the in-memory deque if PostgreSQL is unreachable.
    """
    clamped_limit = max(1, min(int(limit), MAX_LOG_QUERY_LIMIT))
    safe_offset = max(0, int(offset))

    if _ensure_tables_ready():
        try:
            with _SessionLocal() as session:
                total_count = int(
                    session.execute(select(func.count()).select_from(AiopsLog)).scalar_one()
                )
                rows = (
                    session.execute(
                        select(AiopsLog)
                        .order_by(AiopsLog.timestamp_utc.desc(), AiopsLog.id.desc())
                        .offset(safe_offset)
                        .limit(clamped_limit)
                    )
                    .scalars()
                    .all()
                )
                return ([_serialize_log(r) for r in rows], total_count, "postgresql")
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to query logs from PostgreSQL; using in-memory fallback",
                extra={
                    "event": "log_ingestion_db_read_error",
                    "context": {
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    },
                },
            )

    with _fallback_lock:
        records = list(reversed(_log_fallback))

    return (
        records[safe_offset : safe_offset + clamped_limit],
        len(records),
        "memory_fallback",
    )


def get_log_fallback_count() -> int:
    """Return number of log records currently held in the fallback deque."""
    with _fallback_lock:
        return len(_log_fallback)


def clear_log_fallback() -> None:
    """Clear the in-memory fallback buffer (for test isolation)."""
    with _fallback_lock:
        _log_fallback.clear()


# ---------------------------------------------------------------------------
# Stage 4 & Stage 5: Correlation Metadata & Log Search/Query Repository
# ---------------------------------------------------------------------------

def _normalize_utc_dt(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _escape_like_pattern(value: str) -> str:
    """Escape SQL LIKE/ILIKE wildcards (\\, %, _) for literal substring matching."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _reject_nul_bytes(value: str, field_name: str) -> str:
    """Reject embedded NUL bytes before passing text parameters to PostgreSQL."""
    if "\x00" in value:
        raise ValueError(f"{field_name} must not contain NUL bytes.")
    return value


def _validate_search_keyword(q: Optional[str]) -> Optional[str]:
    if q is None:
        return None
    raw = _reject_nul_bytes(str(q), "q")
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_SEARCH_QUERY_LENGTH:
        raise ValueError(
            f"Search query 'q' must not exceed {MAX_SEARCH_QUERY_LENGTH} characters."
        )
    return cleaned


def validate_log_severity_filter(severity: Optional[str]) -> Optional[str]:
    """Strictly validate a single severity query filter against VALID_LOG_SEVERITIES."""
    if severity is None:
        return None
    raw = _reject_nul_bytes(str(severity), "severity")
    cleaned = raw.strip().upper()
    if not cleaned:
        return None
    if cleaned not in VALID_LOG_SEVERITIES:
        raise ValueError(
            f"Invalid severity '{cleaned}'. Allowed values: {', '.join(VALID_LOG_SEVERITIES)}."
        )
    return cleaned


def validate_log_severities_filter(
    severities: Optional[Union[str, Sequence[str]]],
) -> Optional[list[str]]:
    """
    Validate multi-severity query values (repeatable query params and/or comma-separated).

    Returns a canonical ordered deduplicated list of severities, or None if unset/empty.
    """
    if severities is None:
        return None

    raw_items: Sequence[str] = [severities] if isinstance(severities, str) else severities
    tokens: list[str] = []
    for item in raw_items:
        if item is None:
            continue
        raw_item = _reject_nul_bytes(str(item), "severities")
        stripped_item = raw_item.strip()
        if not stripped_item:
            continue
        for part in stripped_item.split(","):
            cleaned_part = part.strip().upper()
            if not cleaned_part:
                raise ValueError(
                    f"Empty value in severities filter. Allowed values: {', '.join(VALID_LOG_SEVERITIES)}."
                )
            if cleaned_part not in VALID_LOG_SEVERITIES:
                raise ValueError(
                    f"Invalid severity '{cleaned_part}'. Allowed values: {', '.join(VALID_LOG_SEVERITIES)}."
                )
            tokens.append(cleaned_part)

    if not tokens:
        return None
    selected = set(tokens)
    return [sev for sev in VALID_LOG_SEVERITIES if sev in selected]


def _validate_bounded_text_filter(
    value: Optional[str],
    *,
    field_name: str,
    max_length: int,
    strip_query: bool = False,
) -> Optional[str]:
    if value is None:
        return None
    raw = _reject_nul_bytes(str(value), field_name)
    if strip_query:
        raw = raw.split("?")[0]
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) > max_length:
        raise ValueError(f"{field_name} filter must not exceed {max_length} characters.")
    return cleaned


def _validate_service_filter(service: Optional[str]) -> Optional[str]:
    return _validate_bounded_text_filter(service, field_name="service", max_length=64)


def _validate_endpoint_filter(endpoint: Optional[str]) -> Optional[str]:
    return _validate_bounded_text_filter(
        endpoint,
        field_name="endpoint",
        max_length=255,
        strip_query=True,
    )


def _validate_error_type_filter(error_type: Optional[str]) -> Optional[str]:
    return _validate_bounded_text_filter(error_type, field_name="error_type", max_length=128)


def _validate_source_filter(source: Optional[str]) -> Optional[str]:
    return _validate_bounded_text_filter(source, field_name="source", max_length=32)


def _validate_method_filter(method: Optional[str]) -> Optional[str]:
    cleaned = _validate_bounded_text_filter(method, field_name="method", max_length=16)
    if cleaned is None:
        return None
    upper = cleaned.upper()
    if not _HTTP_METHOD_FILTER_PATTERN.match(upper):
        raise ValueError("Invalid HTTP method filter format.")
    return upper


def _validate_status_code_filter(status_code: Optional[int]) -> Optional[int]:
    if status_code is None:
        return None
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        raise ValueError("status_code must be an integer between 100 and 599.")
    if not (100 <= status_code <= 599):
        raise ValueError("status_code must be between 100 and 599.")
    return status_code


def _validate_status_class_filter(status_class: Optional[str]) -> Optional[str]:
    if status_class is None:
        return None
    raw = _reject_nul_bytes(str(status_class), "status_class")
    cleaned = raw.strip().lower()
    if not cleaned:
        return None
    if cleaned not in _STATUS_CLASS_RANGES:
        raise ValueError(
            f"Invalid status_class '{cleaned}'. Allowed values: {', '.join(_STATUS_CLASS_RANGES.keys())}."
        )
    return cleaned


def _validate_min_response_time_ms(value: Optional[float]) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("min_response_time_ms must be a non-negative finite number.")
    num = float(value)
    if not math.isfinite(num) or num < 0.0:
        raise ValueError("min_response_time_ms must be a non-negative finite number.")
    return num


def validate_request_id_filter(request_id: Optional[str]) -> Optional[str]:
    """Validate optional request_id query filter."""
    if request_id is None:
        return None
    raw = _reject_nul_bytes(str(request_id), "request_id")
    cleaned = raw.strip()
    if not cleaned:
        return None
    if not _QUERY_REQUEST_ID_PATTERN.match(cleaned):
        raise ValueError(
            "Invalid request_id format. Expected 1-64 alphanumeric, '.', '_' or '-' characters."
        )
    return cleaned


def parse_iso_utc_timestamp(
    raw_ts: Optional[str],
    *,
    param_name: str = "timestamp",
) -> Optional[datetime]:
    """
    Strictly parse an ISO-8601 timestamp string into a timezone-aware UTC datetime.
    Rejects malformed values with ValueError instead of falling back to now().
    """
    if raw_ts is None:
        return None
    raw = _reject_nul_bytes(str(raw_ts), param_name)
    text = raw.strip()
    if not text:
        return None
    if len(text) > 64:
        raise ValueError(f"Invalid {param_name} format.")

    iso_candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(iso_candidate)
    except ValueError as exc:
        raise ValueError(
            f"Invalid {param_name} '{text}'. Expected an ISO-8601 timestamp."
        ) from exc

    return _normalize_utc_dt(parsed)


def validate_sort_params(
    sort_by: Optional[str] = "timestamp_utc",
    sort_order: Optional[str] = "desc",
) -> tuple[str, str]:
    """Validate sort_by and sort_order against explicit allowlists."""
    raw_field = _reject_nul_bytes(str(sort_by or "timestamp_utc"), "sort_by")
    cleaned_field = raw_field.strip()
    if cleaned_field not in VALID_SORT_FIELDS:
        raise ValueError(
            f"Invalid sort_by '{cleaned_field}'. Allowed values: {', '.join(VALID_SORT_FIELDS)}."
        )
    raw_order = _reject_nul_bytes(str(sort_order or "desc"), "sort_order")
    cleaned_order = raw_order.strip().lower()
    if cleaned_order not in VALID_SORT_ORDERS:
        raise ValueError(
            f"Invalid sort_order '{cleaned_order}'. Allowed values: {', '.join(VALID_SORT_ORDERS)}."
        )
    return cleaned_field, cleaned_order


def validate_pagination_params(limit: int, offset: int) -> tuple[int, int]:
    """Validate bounded limit and offset pagination arguments."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer.")
    if not (1 <= limit <= MAX_LOG_QUERY_LIMIT):
        raise ValueError(f"limit must be between 1 and {MAX_LOG_QUERY_LIMIT}.")

    if isinstance(offset, bool) or not isinstance(offset, int):
        raise ValueError("offset must be an integer.")
    if not (0 <= offset <= MAX_LOG_QUERY_OFFSET):
        raise ValueError(f"offset must be between 0 and {MAX_LOG_QUERY_OFFSET}.")

    return limit, offset


def validate_correlation_type_filter(correlation_type: Optional[str]) -> Optional[str]:
    """Validate optional correlation_type filter."""
    if correlation_type is None:
        return None
    raw = _reject_nul_bytes(str(correlation_type), "correlation_type")
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned not in VALID_CORRELATION_TYPES:
        raise ValueError(
            f"Invalid correlation_type '{cleaned}'. Allowed values: {', '.join(VALID_CORRELATION_TYPES)}."
        )
    return cleaned


def _get_correlation_metadata(correlation_type: str) -> tuple[bool, str]:
    return CORRELATION_METADATA.get(
        correlation_type,
        (True, "Heuristic Correlation"),
    )


def _parse_fallback_dt(value: Any) -> datetime:
    if isinstance(value, datetime):
        return _normalize_utc_dt(value)
    parsed = parse_iso_utc_timestamp(str(value or ""), param_name="fallback_timestamp")
    return parsed if parsed is not None else datetime.min.replace(tzinfo=timezone.utc)


def _normalize_log_query_filters(
    *,
    q: Optional[str] = None,
    severity: Optional[str] = None,
    severities: Optional[Union[str, Sequence[str]]] = None,
    service: Optional[str] = None,
    endpoint: Optional[str] = None,
    request_id: Optional[str] = None,
    status_code: Optional[int] = None,
    status_class: Optional[str] = None,
    error_type: Optional[str] = None,
    source: Optional[str] = None,
    method: Optional[str] = None,
    min_response_time_ms: Optional[float] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate and normalize all structured log query/summary filters together."""
    norm_q = _validate_search_keyword(q)
    norm_severity = validate_log_severity_filter(severity)
    norm_severities = validate_log_severities_filter(severities)
    norm_service = _validate_service_filter(service)
    norm_endpoint = _validate_endpoint_filter(endpoint)
    norm_request_id = validate_request_id_filter(request_id)
    norm_status_code = _validate_status_code_filter(status_code)
    norm_status_class = _validate_status_class_filter(status_class)
    norm_error_type = _validate_error_type_filter(error_type)
    norm_source = _validate_source_filter(source)
    norm_method = _validate_method_filter(method)
    norm_min_rt = _validate_min_response_time_ms(min_response_time_ms)
    start_dt = parse_iso_utc_timestamp(start_time, param_name="start_time")
    end_dt = parse_iso_utc_timestamp(end_time, param_name="end_time")

    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        raise ValueError("start_time must be earlier than or equal to end_time.")

    selected_sev_set: set[str] = set()
    if norm_severity is not None:
        selected_sev_set.add(norm_severity)
    if norm_severities is not None:
        selected_sev_set.update(norm_severities)
    effective_severities: Optional[list[str]] = (
        [sev for sev in VALID_LOG_SEVERITIES if sev in selected_sev_set]
        if selected_sev_set
        else None
    )

    normalized = {
        "q": norm_q,
        "q_lower": norm_q.lower() if norm_q is not None else None,
        "severity": norm_severity,
        "severities": effective_severities,
        "severities_set": selected_sev_set if selected_sev_set else None,
        "service": norm_service,
        "endpoint": norm_endpoint,
        "request_id": norm_request_id,
        "status_code": norm_status_code,
        "status_class": norm_status_class,
        "status_range": _STATUS_CLASS_RANGES[norm_status_class] if norm_status_class else None,
        "error_type": norm_error_type,
        "source": norm_source,
        "method": norm_method,
        "min_response_time_ms": norm_min_rt,
        "start_dt": start_dt,
        "end_dt": end_dt,
    }
    applied_filters = {
        "q": norm_q,
        "severity": norm_severity,
        "severities": norm_severities,
        "service": norm_service,
        "endpoint": norm_endpoint,
        "request_id": norm_request_id,
        "status_code": norm_status_code,
        "status_class": norm_status_class,
        "error_type": norm_error_type,
        "source": norm_source,
        "method": norm_method,
        "min_response_time_ms": norm_min_rt,
        "start_time": start_dt.isoformat() if start_dt is not None else None,
        "end_time": end_dt.isoformat() if end_dt is not None else None,
    }
    return normalized, applied_filters


def _build_sql_log_conditions(filters: dict[str, Any]) -> list[Any]:
    """Build parameterized SQLAlchemy filter predicates from normalized filters."""
    conditions: list[Any] = []
    effective_sevs = filters["severities"]
    if effective_sevs is not None:
        if len(effective_sevs) == 1:
            conditions.append(AiopsLog.severity == effective_sevs[0])
        else:
            conditions.append(AiopsLog.severity.in_(effective_sevs))
    if filters["service"] is not None:
        conditions.append(AiopsLog.service == filters["service"])
    if filters["endpoint"] is not None:
        conditions.append(AiopsLog.path == filters["endpoint"])
    if filters["request_id"] is not None:
        conditions.append(AiopsLog.request_id == filters["request_id"])
    if filters["status_code"] is not None:
        conditions.append(AiopsLog.status_code == filters["status_code"])
    if filters["status_range"] is not None:
        low_code, high_code = filters["status_range"]
        conditions.append(AiopsLog.status_code >= low_code)
        conditions.append(AiopsLog.status_code <= high_code)
    if filters["error_type"] is not None:
        conditions.append(AiopsLog.error_type == filters["error_type"])
    if filters["source"] is not None:
        conditions.append(AiopsLog.source == filters["source"])
    if filters["method"] is not None:
        conditions.append(AiopsLog.method == filters["method"])
    if filters["min_response_time_ms"] is not None:
        conditions.append(AiopsLog.response_time_ms >= filters["min_response_time_ms"])
    if filters["start_dt"] is not None:
        conditions.append(AiopsLog.timestamp_utc >= filters["start_dt"])
    if filters["end_dt"] is not None:
        conditions.append(AiopsLog.timestamp_utc <= filters["end_dt"])
    if filters["q"] is not None:
        escaped = _escape_like_pattern(filters["q"])
        conditions.append(AiopsLog.message.ilike(f"%{escaped}%", escape="\\"))
    return conditions


def _matches_fallback_log(rec: dict[str, Any], filters: dict[str, Any]) -> bool:
    """Evaluate normalized filter predicates against an in-memory fallback record."""
    sev_set = filters["severities_set"]
    if sev_set is not None and rec.get("severity") not in sev_set:
        return False
    if filters["service"] is not None and rec.get("service") != filters["service"]:
        return False
    if filters["endpoint"] is not None and rec.get("path") != filters["endpoint"]:
        return False
    if filters["request_id"] is not None and rec.get("request_id") != filters["request_id"]:
        return False
    if filters["status_code"] is not None and rec.get("status_code") != filters["status_code"]:
        return False
    if filters["status_range"] is not None:
        low_code, high_code = filters["status_range"]
        sc = rec.get("status_code")
        if isinstance(sc, bool) or not isinstance(sc, int) or not (low_code <= sc <= high_code):
            return False
    if filters["error_type"] is not None and rec.get("error_type") != filters["error_type"]:
        return False
    if filters["source"] is not None and rec.get("source") != filters["source"]:
        return False
    if filters["method"] is not None:
        rec_method = str(rec.get("method") or "").strip().upper()
        if rec_method != filters["method"]:
            return False
    if filters["min_response_time_ms"] is not None:
        rt = rec.get("response_time_ms")
        if isinstance(rt, bool) or not isinstance(rt, (int, float)) or float(rt) < filters["min_response_time_ms"]:
            return False
    if filters["q_lower"] is not None and filters["q_lower"] not in (rec.get("message") or "").lower():
        return False
    if filters["start_dt"] is not None or filters["end_dt"] is not None:
        rec_ts = _parse_fallback_dt(rec.get("timestamp_utc"))
        if filters["start_dt"] is not None and rec_ts < filters["start_dt"]:
            return False
        if filters["end_dt"] is not None and rec_ts > filters["end_dt"]:
            return False
    return True


def _query_fallback_logs(
    *,
    filters: dict[str, Any],
    sort_by: str,
    sort_order: str,
    limit: int,
    offset: int,
) -> tuple[list[dict], int]:
    """Apply identical filtering, sorting, and pagination to `_log_fallback`."""
    with _fallback_lock:
        snapshot = list(enumerate(_log_fallback))

    matched: list[tuple[int, dict]] = [
        (seq_idx, rec)
        for seq_idx, rec in snapshot
        if _matches_fallback_log(rec, filters)
    ]

    reverse_sort = sort_order == "desc"

    def _extract_sort_value(rec: dict) -> Any:
        if sort_by == "timestamp_utc":
            return _parse_fallback_dt(rec.get("timestamp_utc"))
        if sort_by == "ingested_at":
            return _parse_fallback_dt(rec.get("ingested_at"))
        if sort_by == "severity":
            return _LOG_SEVERITY_RANK.get(str(rec.get("severity") or ""), 0)
        if sort_by == "service":
            return str(rec.get("service") or "").lower()
        return rec.get(sort_by)

    if sort_by in ("status_code", "response_time_ms"):
        non_null = [(seq_idx, rec, _extract_sort_value(rec)) for seq_idx, rec in matched if _extract_sort_value(rec) is not None]
        null_items = [(seq_idx, rec) for seq_idx, rec in matched if _extract_sort_value(rec) is None]
        non_null.sort(key=lambda item: (item[2], item[0]), reverse=reverse_sort)
        null_items.sort(key=lambda item: item[0], reverse=reverse_sort)
        ordered = [item[1] for item in non_null] + [item[1] for item in null_items]
    else:
        matched.sort(
            key=lambda item: (_extract_sort_value(item[1]), item[0]),
            reverse=reverse_sort,
        )
        ordered = [item[1] for item in matched]

    total_count = len(ordered)
    return ordered[offset : offset + limit], total_count


def query_logs(
    *,
    q: Optional[str] = None,
    severity: Optional[str] = None,
    severities: Optional[Union[str, Sequence[str]]] = None,
    service: Optional[str] = None,
    endpoint: Optional[str] = None,
    request_id: Optional[str] = None,
    status_code: Optional[int] = None,
    status_class: Optional[str] = None,
    error_type: Optional[str] = None,
    source: Optional[str] = None,
    method: Optional[str] = None,
    min_response_time_ms: Optional[float] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    sort_by: str = "timestamp_utc",
    sort_order: str = "desc",
    limit: int = DEFAULT_LOG_QUERY_LIMIT,
    offset: int = 0,
) -> dict[str, Any]:
    """
    Search, filter, sort, and paginate structured logs from `aiops_logs`
    using parameterized SQLAlchemy queries, with parity in `memory_fallback`.
    """
    filters, applied_filters = _normalize_log_query_filters(
        q=q,
        severity=severity,
        severities=severities,
        service=service,
        endpoint=endpoint,
        request_id=request_id,
        status_code=status_code,
        status_class=status_class,
        error_type=error_type,
        source=source,
        method=method,
        min_response_time_ms=min_response_time_ms,
        start_time=start_time,
        end_time=end_time,
    )

    norm_sort_by, norm_sort_order = validate_sort_params(sort_by, sort_order)
    safe_limit, safe_offset = validate_pagination_params(limit, offset)

    if _ensure_tables_ready():
        try:
            conditions = _build_sql_log_conditions(filters)

            severity_rank_expr = case(
                _LOG_SEVERITY_RANK,
                value=AiopsLog.severity,
                else_=0,
            )
            sort_expr_map = {
                "timestamp_utc": AiopsLog.timestamp_utc,
                "ingested_at": AiopsLog.ingested_at,
                "severity": severity_rank_expr,
                "service": func.lower(AiopsLog.service),
                "status_code": AiopsLog.status_code,
                "response_time_ms": AiopsLog.response_time_ms,
            }
            primary_expr = sort_expr_map[norm_sort_by]
            if norm_sort_order == "asc":
                primary_order = (
                    primary_expr.asc().nulls_last()
                    if norm_sort_by in ("status_code", "response_time_ms")
                    else primary_expr.asc()
                )
                tie_order = AiopsLog.id.asc()
            else:
                primary_order = (
                    primary_expr.desc().nulls_last()
                    if norm_sort_by in ("status_code", "response_time_ms")
                    else primary_expr.desc()
                )
                tie_order = AiopsLog.id.desc()

            with _SessionLocal() as session:
                count_stmt = select(func.count()).select_from(AiopsLog)
                stmt = select(AiopsLog)
                if conditions:
                    count_stmt = count_stmt.where(*conditions)
                    stmt = stmt.where(*conditions)

                total_count = int(session.execute(count_stmt).scalar_one())
                rows = (
                    session.execute(
                        stmt.order_by(primary_order, tie_order)
                        .offset(safe_offset)
                        .limit(safe_limit)
                    )
                    .scalars()
                    .all()
                )
                serialized = [_serialize_log(row) for row in rows]
                return {
                    "log_count": len(serialized),
                    "total_count": total_count,
                    "limit": safe_limit,
                    "offset": safe_offset,
                    "has_more": (safe_offset + len(serialized)) < total_count,
                    "max_limit": MAX_LOG_QUERY_LIMIT,
                    "max_offset": MAX_LOG_QUERY_OFFSET,
                    "sort_by": norm_sort_by,
                    "sort_order": norm_sort_order,
                    "filters": applied_filters,
                    "storage_mode": _get_storage_backend_name(),
                    "logs": serialized,
                }
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to search logs in database; using in-memory fallback",
                extra={
                    "event": "log_search_db_error",
                    "context": {"error_type": type(exc).__name__},
                },
            )

    fb_logs, fb_total = _query_fallback_logs(
        filters=filters,
        sort_by=norm_sort_by,
        sort_order=norm_sort_order,
        limit=safe_limit,
        offset=safe_offset,
    )
    return {
        "log_count": len(fb_logs),
        "total_count": fb_total,
        "limit": safe_limit,
        "offset": safe_offset,
        "has_more": (safe_offset + len(fb_logs)) < fb_total,
        "max_limit": MAX_LOG_QUERY_LIMIT,
        "max_offset": MAX_LOG_QUERY_OFFSET,
        "sort_by": norm_sort_by,
        "sort_order": norm_sort_order,
        "filters": applied_filters,
        "storage_mode": "memory_fallback",
        "logs": fb_logs,
    }


def _summarize_fallback_logs(
    *,
    filters: dict[str, Any],
    service_limit: int,
) -> dict[str, Any]:
    """Compute log summary statistics over `_log_fallback` with SQL parity."""
    with _fallback_lock:
        snapshot = list(_log_fallback)

    matched = [rec for rec in snapshot if _matches_fallback_log(rec, filters)]
    severity_counts = {sev: 0 for sev in VALID_LOG_SEVERITIES}
    http_4xx_count = 0
    http_5xx_count = 0
    service_buckets: dict[str, dict[str, int]] = {}

    for rec in matched:
        sev = str(rec.get("severity") or "")
        if sev in severity_counts:
            severity_counts[sev] += 1

        sc = rec.get("status_code")
        if not isinstance(sc, bool) and isinstance(sc, int):
            if 400 <= sc <= 499:
                http_4xx_count += 1
            elif 500 <= sc <= 599:
                http_5xx_count += 1

        svc_name = str(rec.get("service") or "")
        if svc_name:
            bucket = service_buckets.get(svc_name)
            if bucket is None:
                bucket = {"count": 0, "error_count": 0}
                service_buckets[svc_name] = bucket
            bucket["count"] += 1
            if sev in ("ERROR", "CRITICAL"):
                bucket["error_count"] += 1

    ordered_services = sorted(
        (
            {
                "service": svc_name,
                "count": stats["count"],
                "error_count": stats["error_count"],
            }
            for svc_name, stats in service_buckets.items()
        ),
        key=lambda item: (-item["count"], item["service"]),
    )

    return {
        "total_logs": len(matched),
        "severity_counts": severity_counts,
        "http_4xx_count": http_4xx_count,
        "http_5xx_count": http_5xx_count,
        "distinct_services": len(ordered_services),
        "service_limit": service_limit,
        "services": ordered_services[:service_limit],
    }


def get_log_summary(
    *,
    service: Optional[str] = None,
    severity: Optional[str] = None,
    severities: Optional[Union[str, Sequence[str]]] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    service_limit: int = DEFAULT_SUMMARY_SERVICES_LIMIT,
) -> dict[str, Any]:
    """
    Aggregate bounded log monitoring statistics from `aiops_logs` using
    database-side GROUP BY / COUNT queries, with parity in `memory_fallback`.
    """
    if isinstance(service_limit, bool) or not isinstance(service_limit, int):
        raise ValueError("service_limit must be an integer.")
    if not (1 <= service_limit <= MAX_SUMMARY_SERVICES_LIMIT):
        raise ValueError(
            f"service_limit must be between 1 and {MAX_SUMMARY_SERVICES_LIMIT}."
        )

    filters, applied_filters = _normalize_log_query_filters(
        severity=severity,
        severities=severities,
        service=service,
        start_time=start_time,
        end_time=end_time,
    )
    summary_filters = {
        "severity": applied_filters["severity"],
        "severities": applied_filters["severities"],
        "service": applied_filters["service"],
        "start_time": applied_filters["start_time"],
        "end_time": applied_filters["end_time"],
    }

    if _ensure_tables_ready():
        try:
            conditions = _build_sql_log_conditions(filters)
            with _SessionLocal() as session:
                agg_stmt = select(
                    func.count().label("total_logs"),
                    func.coalesce(
                        func.sum(
                            case(
                                (
                                    (AiopsLog.status_code >= 400)
                                    & (AiopsLog.status_code < 500),
                                    1,
                                ),
                                else_=0,
                            )
                        ),
                        0,
                    ).label("http_4xx_count"),
                    func.coalesce(
                        func.sum(
                            case(
                                (
                                    (AiopsLog.status_code >= 500)
                                    & (AiopsLog.status_code < 600),
                                    1,
                                ),
                                else_=0,
                            )
                        ),
                        0,
                    ).label("http_5xx_count"),
                    func.count(func.distinct(AiopsLog.service)).label("distinct_services"),
                ).select_from(AiopsLog)
                if conditions:
                    agg_stmt = agg_stmt.where(*conditions)
                agg_row = session.execute(agg_stmt).one()

                sev_stmt = select(
                    AiopsLog.severity,
                    func.count().label("cnt"),
                ).select_from(AiopsLog)
                if conditions:
                    sev_stmt = sev_stmt.where(*conditions)
                sev_stmt = sev_stmt.group_by(AiopsLog.severity)

                severity_counts = {sev: 0 for sev in VALID_LOG_SEVERITIES}
                for sev_name, sev_cnt in session.execute(sev_stmt).all():
                    if sev_name in severity_counts:
                        severity_counts[sev_name] = int(sev_cnt)

                svc_count_expr = func.count().label("log_count")
                svc_err_expr = func.coalesce(
                    func.sum(
                        case(
                            (AiopsLog.severity.in_(("ERROR", "CRITICAL")), 1),
                            else_=0,
                        )
                    ),
                    0,
                ).label("error_count")
                svc_stmt = select(
                    AiopsLog.service,
                    svc_count_expr,
                    svc_err_expr,
                ).select_from(AiopsLog)
                if conditions:
                    svc_stmt = svc_stmt.where(*conditions)
                svc_stmt = (
                    svc_stmt.group_by(AiopsLog.service)
                    .order_by(svc_count_expr.desc(), AiopsLog.service.asc())
                    .limit(service_limit)
                )
                services = [
                    {
                        "service": str(svc_name),
                        "count": int(log_cnt),
                        "error_count": int(err_cnt),
                    }
                    for svc_name, log_cnt, err_cnt in session.execute(svc_stmt).all()
                    if svc_name
                ]

                return {
                    "total_logs": int(agg_row.total_logs or 0),
                    "severity_counts": severity_counts,
                    "http_4xx_count": int(agg_row.http_4xx_count or 0),
                    "http_5xx_count": int(agg_row.http_5xx_count or 0),
                    "distinct_services": int(agg_row.distinct_services or 0),
                    "service_limit": service_limit,
                    "services": services,
                    "filters": summary_filters,
                    "storage_mode": _get_storage_backend_name(),
                }
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to aggregate log summary in database; using in-memory fallback",
                extra={
                    "event": "log_summary_db_error",
                    "context": {"error_type": type(exc).__name__},
                },
            )

    fb_summary = _summarize_fallback_logs(
        filters=filters,
        service_limit=service_limit,
    )
    return {
        **fb_summary,
        "filters": summary_filters,
        "storage_mode": "memory_fallback",
    }


def _persist_correlation_links_in_session(
    session: Any,
    incident_id: str,
    ranked: list[dict[str, Any]],
) -> int:
    """
    Persist unique `(incident_id, log_id)` correlation links safely.
    Uses savepoints so concurrent refreshes cannot create duplicate rows and
    non-conflicting links still commit cleanly.
    """
    if not ranked:
        return 0

    existing_log_ids = set(
        session.execute(
            select(AiopsIncidentLogLink.log_id).where(
                AiopsIncidentLogLink.incident_id == incident_id
            )
        )
        .scalars()
        .all()
    )
    now_utc = datetime.now(timezone.utc)
    new_links = [
        AiopsIncidentLogLink(
            incident_id=incident_id,
            log_id=item["log_id"],
            correlation_type=item["correlation_type"],
            correlation_score=item["correlation_score"],
            created_at=now_utc,
        )
        for item in ranked
        if item["log_id"] not in existing_log_ids
    ]
    if not new_links:
        return 0

    links_persisted = 0
    try:
        with session.begin_nested():
            session.add_all(new_links)
            session.flush()
        links_persisted = len(new_links)
    except IntegrityError:
        for item in ranked:
            if item["log_id"] in existing_log_ids:
                continue
            link_row = AiopsIncidentLogLink(
                incident_id=incident_id,
                log_id=item["log_id"],
                correlation_type=item["correlation_type"],
                correlation_score=item["correlation_score"],
                created_at=now_utc,
            )
            try:
                with session.begin_nested():
                    session.add(link_row)
                    session.flush()
                links_persisted += 1
                existing_log_ids.add(item["log_id"])
            except IntegrityError:
                continue

    session.commit()
    return links_persisted


def _correlate_in_session(
    session: Any,
    incident_row: AiopsIncident,
    mapped_request_id: Optional[str],
    *,
    window_seconds: int,
    limit: int,
    persist_links: bool,
) -> tuple[list[dict[str, Any]], int]:
    """Compute ranked correlated logs and optionally persist unique link rows."""
    incident_ts = _normalize_utc_dt(incident_row.timestamp_utc)
    window_start = incident_ts - timedelta(seconds=window_seconds)
    window_end = incident_ts + timedelta(seconds=window_seconds)

    conditions = [
        (AiopsLog.path == incident_row.path)
        & (AiopsLog.timestamp_utc >= window_start)
        & (AiopsLog.timestamp_utc <= window_end),
        (AiopsLog.severity.in_(("ERROR", "CRITICAL")))
        & (AiopsLog.timestamp_utc >= window_start)
        & (AiopsLog.timestamp_utc <= window_end),
    ]
    if mapped_request_id is not None:
        conditions.append(AiopsLog.request_id == mapped_request_id)

    candidate_rows = (
        session.execute(select(AiopsLog).where(or_(*conditions)))
        .scalars()
        .all()
    )

    best_matches: dict[str, dict[str, Any]] = {}
    for log_row in candidate_rows:
        log_ts = _normalize_utc_dt(log_row.timestamp_utc)
        delta_sec = abs((log_ts - incident_ts).total_seconds())

        if mapped_request_id is not None and log_row.request_id == mapped_request_id:
            corr_type = "exact_request_id"
            corr_score = 1.0
        elif log_row.path == incident_row.path and delta_sec <= window_seconds:
            corr_type = "endpoint_time_window"
            corr_score = round(0.50 + 0.35 * max(0.0, 1.0 - (delta_sec / window_seconds)), 4)
        elif log_row.severity in ("ERROR", "CRITICAL") and delta_sec <= window_seconds:
            corr_type = "error_proximity"
            corr_score = round(0.25 + 0.35 * max(0.0, 1.0 - (delta_sec / window_seconds)), 4)
        else:
            continue

        is_heuristic, confidence_label = _get_correlation_metadata(corr_type)
        existing = best_matches.get(log_row.log_id)
        if existing is None or corr_score > existing["correlation_score"]:
            entry = _serialize_log(log_row)
            entry["correlation_type"] = corr_type
            entry["correlation_score"] = corr_score
            entry["is_heuristic"] = is_heuristic
            entry["confidence_label"] = confidence_label
            best_matches[log_row.log_id] = entry

    ranked = sorted(
        best_matches.values(),
        key=lambda item: (item["correlation_score"], item["timestamp_utc"]),
        reverse=True,
    )[:limit]

    links_persisted = 0
    if persist_links and ranked:
        links_persisted = _persist_correlation_links_in_session(
            session, incident_row.incident_id, ranked
        )

    return ranked, links_persisted


def correlate_logs_for_incident(
    incident_id: str,
    *,
    window_seconds: int = 30,
    limit: int = 50,
    persist_links: bool = True,
) -> dict[str, Any]:
    """
    Correlate structured logs (`aiops_logs`) with an incident (`aiops_incidents`).

    Correlation tiers:
    1. `exact_request_id` (deterministic, score=1.0, is_heuristic=False)
       using `aiops_incident_requests`.
    2. `endpoint_time_window` (heuristic, score=0.50..0.85, is_heuristic=True)
       matching `incident.path` within +/- `window_seconds`.
    3. `error_proximity` (heuristic, score=0.25..0.60, is_heuristic=True)
       matching ERROR/CRITICAL logs within +/- `window_seconds`.

    Prevents duplicate `aiops_incident_log_links` rows and includes an explicit
    non-causal disclaimer.
    """
    cleaned_id = str(incident_id or "").strip()
    if not _INCIDENT_ID_PATTERN.match(cleaned_id):
        raise ValueError(
            "Invalid incident_id format. Expected 3-64 alphanumeric, '-' or '_' characters."
        )

    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int):
        raise ValueError("window_seconds must be an integer.")
    if not (1 <= window_seconds <= MAX_CORRELATION_WINDOW_SECONDS):
        raise ValueError(
            f"window_seconds must be between 1 and {MAX_CORRELATION_WINDOW_SECONDS}."
        )

    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer.")
    if not (1 <= limit <= MAX_LOG_QUERY_LIMIT):
        raise ValueError(f"limit must be between 1 and {MAX_LOG_QUERY_LIMIT}.")

    if not _ensure_tables_ready():
        return {
            "incident_id": cleaned_id,
            "request_id": None,
            "window_seconds": window_seconds,
            "correlated_count": 0,
            "links_persisted": 0,
            "storage_backend": "memory_fallback",
            "correlation_disclaimer": CORRELATION_DISCLAIMER,
            "correlated_logs": [],
        }

    try:
        with _SessionLocal() as session:
            incident_row = session.execute(
                select(AiopsIncident).where(AiopsIncident.incident_id == cleaned_id)
            ).scalar_one_or_none()

            if incident_row is None:
                raise LookupError(f"Incident '{cleaned_id}' not found.")

            req_map = session.execute(
                select(AiopsIncidentRequest).where(
                    AiopsIncidentRequest.incident_id == cleaned_id
                )
            ).scalar_one_or_none()
            mapped_request_id = req_map.request_id if req_map is not None else None

            ranked, links_persisted = _correlate_in_session(
                session,
                incident_row,
                mapped_request_id,
                window_seconds=window_seconds,
                limit=limit,
                persist_links=persist_links,
            )

            return {
                "incident_id": cleaned_id,
                "request_id": mapped_request_id,
                "window_seconds": window_seconds,
                "correlated_count": len(ranked),
                "links_persisted": links_persisted,
                "storage_backend": _get_storage_backend_name(),
                "correlation_disclaimer": CORRELATION_DISCLAIMER,
                "correlated_logs": ranked,
            }

    except LookupError:
        raise
    except OperationalError as exc:
        logger.error(
            "AIOps: Database unavailable during incident-log correlation",
            extra={
                "event": "log_correlation_db_error",
                "context": {
                    "incident_id": cleaned_id,
                    "error_type": type(exc).__name__,
                },
            },
        )
        return {
            "incident_id": cleaned_id,
            "request_id": None,
            "window_seconds": window_seconds,
            "correlated_count": 0,
            "links_persisted": 0,
            "storage_backend": "memory_fallback",
            "correlation_disclaimer": CORRELATION_DISCLAIMER,
            "correlated_logs": [],
        }


def get_incident_logs(
    incident_id: str,
    *,
    correlation_type: Optional[str] = None,
    refresh: bool = False,
    allow_lazy_persist: bool = True,
    window_seconds: int = 30,
    limit: int = DEFAULT_LOG_QUERY_LIMIT,
    offset: int = 0,
) -> dict[str, Any]:
    """
    Retrieve correlated logs associated with an incident (`aiops_incidents`).

    Reuses existing `aiops_incident_log_links` records unless `refresh=True` or
    (`existing_link is None` and `allow_lazy_persist` is enabled). Always verifies
    that the incident exists and preserves correlation metadata and disclaimer.
    """
    cleaned_id = str(incident_id or "").strip()
    if not _INCIDENT_ID_PATTERN.match(cleaned_id):
        raise ValueError(
            "Invalid incident_id format. Expected 3-64 alphanumeric, '-' or '_' characters."
        )

    norm_corr_type = validate_correlation_type_filter(correlation_type)

    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int):
        raise ValueError("window_seconds must be an integer.")
    if not (1 <= window_seconds <= MAX_CORRELATION_WINDOW_SECONDS):
        raise ValueError(
            f"window_seconds must be between 1 and {MAX_CORRELATION_WINDOW_SECONDS}."
        )

    safe_limit, safe_offset = validate_pagination_params(limit, offset)

    if not _ensure_tables_ready():
        raise LogDatabaseError("Persistent log store is unavailable.")

    try:
        with _SessionLocal() as session:
            incident_row = session.execute(
                select(AiopsIncident).where(AiopsIncident.incident_id == cleaned_id)
            ).scalar_one_or_none()
            if incident_row is None:
                raise LookupError(f"Incident '{cleaned_id}' not found.")

            req_map = session.execute(
                select(AiopsIncidentRequest).where(
                    AiopsIncidentRequest.incident_id == cleaned_id
                )
            ).scalar_one_or_none()
            mapped_request_id = req_map.request_id if req_map is not None else None

            existing_link = session.execute(
                select(AiopsIncidentLogLink.id)
                .where(AiopsIncidentLogLink.incident_id == cleaned_id)
                .limit(1)
            ).scalar_one_or_none()

            refreshed = False
            if refresh or (existing_link is None and allow_lazy_persist):
                _correlate_in_session(
                    session,
                    incident_row,
                    mapped_request_id,
                    window_seconds=window_seconds,
                    limit=MAX_LOG_QUERY_LIMIT,
                    persist_links=True,
                )
                refreshed = True

            link_conditions = [AiopsIncidentLogLink.incident_id == cleaned_id]
            if norm_corr_type is not None:
                link_conditions.append(
                    AiopsIncidentLogLink.correlation_type == norm_corr_type
                )

            total_count = int(
                session.execute(
                    select(func.count())
                    .select_from(AiopsIncidentLogLink)
                    .where(*link_conditions)
                ).scalar_one()
            )

            rows = session.execute(
                select(AiopsIncidentLogLink, AiopsLog)
                .join(AiopsLog, AiopsIncidentLogLink.log_id == AiopsLog.log_id)
                .where(*link_conditions)
                .order_by(
                    AiopsIncidentLogLink.correlation_score.desc(),
                    AiopsLog.timestamp_utc.desc(),
                    AiopsLog.id.desc(),
                )
                .offset(safe_offset)
                .limit(safe_limit)
            ).all()

            correlated_logs: list[dict[str, Any]] = []
            for link_row, log_row in rows:
                is_heuristic, confidence_label = _get_correlation_metadata(
                    link_row.correlation_type
                )
                entry = _serialize_log(log_row)
                entry["correlation_type"] = link_row.correlation_type
                entry["correlation_score"] = round(float(link_row.correlation_score), 4)
                entry["is_heuristic"] = is_heuristic
                entry["confidence_label"] = confidence_label
                correlated_logs.append(entry)

            return {
                "incident_id": cleaned_id,
                "request_id": mapped_request_id,
                "correlation_type": norm_corr_type,
                "window_seconds": window_seconds,
                "refreshed": refreshed,
                "log_count": len(correlated_logs),
                "total_count": total_count,
                "limit": safe_limit,
                "offset": safe_offset,
                "has_more": (safe_offset + len(correlated_logs)) < total_count,
                "max_limit": MAX_LOG_QUERY_LIMIT,
                "max_offset": MAX_LOG_QUERY_OFFSET,
                "storage_mode": _get_storage_backend_name(),
                "correlation_disclaimer": CORRELATION_DISCLAIMER,
                "correlated_logs": correlated_logs,
            }

    except LookupError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error retrieving incident logs",
            extra={
                "event": "incident_logs_db_error",
                "context": {
                    "incident_id": cleaned_id,
                    "error_type": type(exc).__name__,
                },
            },
        )
        raise LogDatabaseError(
            f"Database error retrieving incident logs: {type(exc).__name__}"
        ) from exc
