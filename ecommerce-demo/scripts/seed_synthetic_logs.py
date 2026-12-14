"""
ecommerce-demo/scripts/seed_synthetic_logs.py
=============================================
Idempotent utility script to seed 200 deterministic synthetic log records into
the Explainable AIOps platform via the existing `POST /aiops/logs/ingest` API.

Safety Guarantees:
* Uses ONLY public HTTP endpoints (`/health`, `/health/database`,
  `GET /aiops/logs`, and `POST /aiops/logs/ingest`).
* Never executes DELETE, UPDATE, or TRUNCATE and never touches existing logs.
* Checks PostgreSQL readiness and verifies `storage_backend == "postgresql"`
  and `persisted == accepted == len(batch)` on every batch, aborting
  immediately if PostgreSQL persistence cannot be confirmed.
* Idempotent: queries existing `[SYN-S6-` records (`req-syn-s6-001`..`200`)
  first and inserts only missing sequence entries.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any


DEFAULT_BASE_URL = "http://127.0.0.1:8000"
TOTAL_RECORDS = 200
MAX_BATCH_SIZE = 100
MAX_BODY_BYTES = 512 * 1024
HTTP_TIMEOUT_SECONDS = 15

DATASET_NAME = "stage6_log_explorer_v1"
REQUEST_ID_PREFIX = "req-syn-s6-"
MESSAGE_TAG_PREFIX = "[SYN-S6-"

# Weighted operational scenarios covering all 5 severities, multiple services,
# endpoints, HTTP methods, status codes, error types, and realistic latencies.
_SCENARIOS: tuple[dict[str, Any], ...] = (
    {
        "severity": "INFO",
        "service": "ecommerce-demo",
        "source": "ecommerce_app",
        "method": "GET",
        "path": "/products/",
        "status_code": 200,
        "base_ms": 18.0,
        "jitter_ms": 22.0,
        "event": "http_request",
        "error_type": None,
        "template": "Product catalog listed successfully (items=24)",
    },
    {
        "severity": "INFO",
        "service": "orders-service",
        "source": "ecommerce_app",
        "method": "POST",
        "path": "/orders/",
        "status_code": 201,
        "base_ms": 42.0,
        "jitter_ms": 55.0,
        "event": "order_created",
        "error_type": None,
        "template": "Order created and queued for fulfillment",
    },
    {
        "severity": "INFO",
        "service": "payments-service",
        "source": "cloud_api",
        "method": "POST",
        "path": "/payments/",
        "status_code": 200,
        "base_ms": 64.0,
        "jitter_ms": 70.0,
        "event": "payment_success",
        "error_type": None,
        "template": "Payment authorization settled via gateway",
    },
    {
        "severity": "INFO",
        "service": "api-gateway",
        "source": "api_gateway",
        "method": "GET",
        "path": "/users/",
        "status_code": 200,
        "base_ms": 14.0,
        "jitter_ms": 18.0,
        "event": "http_request",
        "error_type": None,
        "template": "Customer profile directory fetched",
    },
    {
        "severity": "DEBUG",
        "service": "catalog-service",
        "source": "worker_pool",
        "method": "GET",
        "path": "/products/",
        "status_code": 200,
        "base_ms": 6.5,
        "jitter_ms": 9.0,
        "event": "cache_hit",
        "error_type": None,
        "template": "Catalog Redis cache hit for featured SKU slice",
    },
    {
        "severity": "DEBUG",
        "service": "api-gateway",
        "source": "api_gateway",
        "method": "GET",
        "path": "/health",
        "status_code": 200,
        "base_ms": 3.2,
        "jitter_ms": 4.5,
        "event": "health_probe",
        "error_type": None,
        "template": "Internal readiness probe completed",
    },
    {
        "severity": "WARNING",
        "service": "orders-service",
        "source": "ecommerce_app",
        "method": "POST",
        "path": "/orders/101/items",
        "status_code": 400,
        "base_ms": 28.0,
        "jitter_ms": 35.0,
        "event": "validation_warning",
        "error_type": "ValidationError",
        "template": "Order item quantity exceeded single-cart threshold",
    },
    {
        "severity": "WARNING",
        "service": "auth-gateway",
        "source": "cloud_api",
        "method": "GET",
        "path": "/users/",
        "status_code": 401,
        "base_ms": 19.0,
        "jitter_ms": 24.0,
        "event": "auth_rejected",
        "error_type": "AuthenticationError",
        "template": "Rejected expired session signature on user lookup",
    },
    {
        "severity": "WARNING",
        "service": "orders-service",
        "source": "ecommerce_app",
        "method": "GET",
        "path": "/orders/",
        "status_code": 404,
        "base_ms": 16.0,
        "jitter_ms": 20.0,
        "event": "resource_not_found",
        "error_type": "ResourceNotFoundError",
        "template": "Requested order record was not found in archive",
    },
    {
        "severity": "WARNING",
        "service": "payments-service",
        "source": "cloud_api",
        "method": "POST",
        "path": "/payments/",
        "status_code": 200,
        "base_ms": 920.0,
        "jitter_ms": 480.0,
        "event": "slow_upstream",
        "error_type": None,
        "template": "Payment gateway response latency elevated above 900ms",
    },
    {
        "severity": "ERROR",
        "service": "orders-service",
        "source": "ecommerce_app",
        "method": "POST",
        "path": "/orders/",
        "status_code": 500,
        "base_ms": 1150.0,
        "jitter_ms": 850.0,
        "event": "db_query_error",
        "error_type": "DatabaseConnectionError",
        "template": "PostgreSQL transaction failed during order creation",
    },
    {
        "severity": "ERROR",
        "service": "payments-service",
        "source": "cloud_api",
        "method": "POST",
        "path": "/payments/",
        "status_code": 502,
        "base_ms": 1820.0,
        "jitter_ms": 950.0,
        "event": "payment_failed",
        "error_type": "UpstreamGatewayError",
        "template": "Upstream payment acquirer returned HTTP 502 bad gateway",
    },
    {
        "severity": "ERROR",
        "service": "inventory-worker",
        "source": "worker_pool",
        "method": "POST",
        "path": "/orders/101/items",
        "status_code": 504,
        "base_ms": 2950.0,
        "jitter_ms": 1100.0,
        "event": "upstream_timeout",
        "error_type": "TimeoutError",
        "template": "Inventory reservation lock timed out waiting for commit",
    },
    {
        "severity": "CRITICAL",
        "service": "payments-service",
        "source": "cloud_api",
        "method": "POST",
        "path": "/payments/",
        "status_code": 503,
        "base_ms": 3400.0,
        "jitter_ms": 1450.0,
        "event": "circuit_breaker_open",
        "error_type": "ServiceUnavailableError",
        "template": "Payment circuit breaker tripped after consecutive failures",
    },
    {
        "severity": "CRITICAL",
        "service": "orders-service",
        "source": "ecommerce_app",
        "method": "POST",
        "path": "/orders/",
        "status_code": 500,
        "base_ms": 4100.0,
        "jitter_ms": 750.0,
        "event": "db_pool_exhausted",
        "error_type": "PoolExhaustedError",
        "template": "Primary checkout DB connection pool saturated",
    },
)

_REGIONS: tuple[str, ...] = ("ap-south-1", "us-east-1", "eu-west-1")


def _http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    data_bytes: bytes | None = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        raw_json = json.dumps(payload, separators=(",", ":"))
        data_bytes = raw_json.encode("utf-8")
        if len(data_bytes) > MAX_BODY_BYTES:
            raise RuntimeError(
                f"Prepared payload size ({len(data_bytes)} bytes) exceeds "
                f"MAX_BODY_BYTES ({MAX_BODY_BYTES} bytes)."
            )
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(
        url=url,
        data=data_bytes,
        headers=headers,
        method=method.upper(),
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            status = int(resp.status)
            body_text = resp.read().decode("utf-8")
            parsed = json.loads(body_text) if body_text.strip() else {}
            return status, parsed
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"HTTP {exc.code} from {method} {url}: {err_body}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(
            f"Unable to reach {url}: {exc.reason}"
        ) from exc


def verify_backend_and_postgres(base_url: str) -> str:
    """Confirm FastAPI and PostgreSQL are healthy before doing anything."""
    st_health, health_body = _http_json("GET", f"{base_url}/health")
    if st_health != 200 or health_body.get("status") != "healthy":
        raise RuntimeError(f"Unexpected /health response: status={st_health}, body={health_body}")

    st_db, db_body = _http_json("GET", f"{base_url}/health/database")
    db_name = db_body.get("database")
    if st_db != 200 or db_body.get("status") != "connected" or not db_name:
        raise RuntimeError(
            f"PostgreSQL health check failed: status={st_db}, body={db_body}"
        )
    return str(db_name)


def fetch_existing_synthetic_request_ids(base_url: str) -> set[str]:
    """
    Query GET /aiops/logs for existing synthetic records (`[SYN-S6-`) and
    return the set of `req-syn-s6-*` request IDs already persisted in PostgreSQL.
    """
    existing_ids: set[str] = set()
    offset = 0
    page_limit = 200

    while True:
        query = urllib.parse.urlencode({
            "q": MESSAGE_TAG_PREFIX,
            "limit": page_limit,
            "offset": offset,
        })
        st, body = _http_json("GET", f"{base_url}/aiops/logs?{query}")
        if st != 200:
            raise RuntimeError(f"GET /aiops/logs returned unexpected HTTP {st}")

        storage_mode = body.get("storage_mode")
        if storage_mode != "postgresql":
            raise RuntimeError(
                f"PostgreSQL persistence not active (storage_mode={storage_mode!r}). "
                "Aborting before seeding."
            )

        rows = body.get("logs") or []
        for row in rows:
            req_id = row.get("request_id")
            if isinstance(req_id, str) and req_id.startswith(REQUEST_ID_PREFIX):
                existing_ids.add(req_id)

        if not body.get("has_more") or not rows:
            break
        offset += page_limit
        if offset > 10000:
            break

    return existing_ids


def build_synthetic_logs(anchor_utc: datetime | None = None) -> list[dict[str, Any]]:
    """
    Build 200 deterministic synthetic log entries spread evenly across the
    previous 24 hours relative to `anchor_utc`.
    """
    anchor = (anchor_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    records: list[dict[str, Any]] = []

    # 86,400 seconds / 200 = 432 seconds between entries across the last 24h.
    step_seconds = 432

    for seq in range(1, TOTAL_RECORDS + 1):
        idx = seq - 1
        scenario = _SCENARIOS[idx % len(_SCENARIOS)]

        # Spread from (anchor - 24h) forward to (anchor - 432s)
        offset_sec = (TOTAL_RECORDS - seq + 1) * step_seconds
        ts_utc = anchor - timedelta(seconds=offset_sec)

        fraction = ((idx * 37) % 100) / 100.0
        response_time_ms = round(scenario["base_ms"] + scenario["jitter_ms"] * fraction, 2)

        tag = f"{MESSAGE_TAG_PREFIX}{seq:03d}]"
        request_id = f"{REQUEST_ID_PREFIX}{seq:03d}"
        attempt = 1 if scenario["severity"] in ("DEBUG", "INFO") else ((idx % 3) + 1)

        entry: dict[str, Any] = {
            "timestamp_utc": ts_utc.isoformat(),
            "source": scenario["source"],
            "service": scenario["service"],
            "severity": scenario["severity"],
            "event": scenario["event"],
            "request_id": request_id,
            "method": scenario["method"],
            "path": scenario["path"],
            "status_code": scenario["status_code"],
            "response_time_ms": response_time_ms,
            "message": f"{tag} {scenario['template']} (seq={seq})",
            "context": {
                "synthetic": True,
                "dataset": DATASET_NAME,
                "synthetic_seq": seq,
                "region": _REGIONS[idx % len(_REGIONS)],
                "attempt": attempt,
            },
        }
        if scenario["error_type"] is not None:
            entry["error_type"] = scenario["error_type"]

        records.append(entry)

    return records


def ingest_in_batches(base_url: str, records: list[dict[str, Any]]) -> tuple[int, list[str]]:
    """
    Submit `records` to POST /aiops/logs/ingest in batches of <= 100,
    strictly verifying PostgreSQL persistence on every response.
    """
    total_persisted = 0
    created_log_ids: list[str] = []

    for start in range(0, len(records), MAX_BATCH_SIZE):
        batch = records[start : start + MAX_BATCH_SIZE]
        batch_num = (start // MAX_BATCH_SIZE) + 1
        st, resp = _http_json(
            "POST",
            f"{base_url}/aiops/logs/ingest",
            payload={"logs": batch},
        )
        if st != 200:
            raise RuntimeError(f"Batch {batch_num} failed with HTTP {st}: {resp}")

        received = resp.get("received")
        accepted = resp.get("accepted")
        persisted = resp.get("persisted")
        failed = resp.get("failed")
        storage_backend = resp.get("storage_backend")
        log_ids = resp.get("log_ids") or []

        if storage_backend != "postgresql":
            raise RuntimeError(
                f"Batch {batch_num} was NOT persisted to PostgreSQL "
                f"(storage_backend={storage_backend!r}, persisted={persisted}). Aborting immediately."
            )

        if (
            received != len(batch)
            or accepted != len(batch)
            or persisted != len(batch)
            or failed != 0
            or len(log_ids) != len(batch)
        ):
            raise RuntimeError(
                f"Batch {batch_num} verification mismatch: expected {len(batch)} persisted, "
                f"got received={received}, accepted={accepted}, persisted={persisted}, "
                f"failed={failed}, log_ids={len(log_ids)}."
            )

        total_persisted += int(persisted)
        created_log_ids.extend(log_ids)
        print(
            f"  [BATCH {batch_num}] accepted={accepted}, persisted={persisted}, "
            f"failed={failed}, storage_backend={storage_backend}"
        )

    return total_persisted, created_log_ids


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Idempotently seed 200 synthetic logs via POST /aiops/logs/ingest."
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"FastAPI backend base URL (default: {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Check existing synthetic records and print plan without ingesting.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    base_url = args.base_url.rstrip("/")

    print("=" * 64)
    print("  EXPLAINABLE AIOPS — SYNTHETIC LOG SEEDER (200 RECORDS)")
    print("=" * 64)

    try:
        db_name = verify_backend_and_postgres(base_url)
        print(f"Backend healthy | PostgreSQL connected (database={db_name})")

        existing_ids = fetch_existing_synthetic_request_ids(base_url)
        print(f"Existing synthetic records found: {len(existing_ids)}")

        all_records = build_synthetic_logs()
        missing_records = [
            rec for rec in all_records if rec["request_id"] not in existing_ids
        ]
        print(f"Synthetic records to insert: {len(missing_records)}")

        if not missing_records:
            print("All 200 synthetic log records already exist. Nothing to insert.")
            return 0

        if args.dry_run:
            print("[DRY RUN] Skipping POST /aiops/logs/ingest.")
            return 0

        persisted_count, log_ids = ingest_in_batches(base_url, missing_records)
        final_ids = fetch_existing_synthetic_request_ids(base_url)

        print("-" * 64)
        print(f"Inserted in this run : {persisted_count} (log_ids={len(log_ids)})")
        print(f"Total synthetic logs : {len(final_ids)} / {TOTAL_RECORDS}")
        print("Status               : SUCCESS (PostgreSQL verified)")
        print("=" * 64)
        return 0

    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
