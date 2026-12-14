"""
ecommerce-demo/scripts/test_evaluate_observation_window.py
==========================================================
Stage A isolated test suite for `evaluate_observation_window()` in
`app/anomaly_detection.py`.

Safety:
* Uses existing trained LSTM model, scaler, and threshold artifacts (read-only).
* Never modifies ML artifacts, database records, or live middleware state.
* Restores `_window`, artifact globals, and `app.main._latest_detection_result`
  in `finally` blocks.
"""

from __future__ import annotations

import copy
import csv
import math
import sys
from pathlib import Path
from unittest.mock import patch

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.anomaly_detection as ad
import app.main as main_mod
from app.anomaly_detection import (
    AnomalyResult,
    FEATURE_NAMES,
    N_FEATURES,
    WINDOW_SIZE,
    evaluate_observation_window,
    get_detector_status,
    record_observation,
    reset_window,
)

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


def _build_normal_window() -> list[tuple[str, int, float]]:
    """
    Build a 10-observation in-distribution normal window, preferring the
    held-out test CSV if present in `ecommerce-demo/data/`.
    """
    csv_path = ECOMMERCE_ROOT / "data" / "traffic_normal_extended_feature_metadata.csv"
    if csv_path.exists():
        try:
            with csv_path.open("r", encoding="utf-8") as fh:
                rows = [
                    r
                    for r in csv.DictReader(fh)
                    if r.get("path") and r.get("status_code") and r.get("measured_response_time_ms")
                ]
            if len(rows) >= 520:
                slice_rows = rows[510 : 510 + WINDOW_SIZE]
                return [
                    (
                        r["path"].strip(),
                        int(r["status_code"]),
                        float(r["measured_response_time_ms"]),
                    )
                    for r in slice_rows
                ]
        except Exception:
            pass

    cyclic = [
        ("/health", 200, 25.0),
        ("/products/", 200, 28.0),
        ("/debug/test-latency", 200, 135.0),
    ]
    return [cyclic[i % len(cyclic)] for i in range(WINDOW_SIZE)]


def _build_anomalous_window() -> list[tuple[str, int | None, float]]:
    return [
        ("/health", None, 5000.0) if i % 2 == 0 else ("/does-not-exist", 500, 4500.0)
        for i in range(WINDOW_SIZE)
    ]


def test_exact_10_observations_and_equivalence() -> None:
    print("\n[TEST 1] Valid 10-observation window & equivalence with record_observation")
    normal_window = _build_normal_window()

    res_pure = evaluate_observation_window(normal_window)
    _assert(isinstance(res_pure, AnomalyResult), "Returns AnomalyResult instance")
    _assert(res_pure.error_message is None, "No error_message on valid 10-step window", f"got {res_pure.error_message}")
    _assert(res_pure.window_ready is True, "window_ready is True")
    _assert(res_pure.window_size == WINDOW_SIZE, f"window_size == {WINDOW_SIZE}", f"got {res_pure.window_size}")
    _assert(
        isinstance(res_pure.reconstruction_error, float)
        and math.isfinite(res_pure.reconstruction_error)
        and res_pure.reconstruction_error >= 0.0,
        "reconstruction_error is finite non-negative float",
        f"got {res_pure.reconstruction_error}",
    )
    _assert(
        res_pure.is_anomaly == (res_pure.reconstruction_error > res_pure.threshold),
        "is_anomaly strictly matches reconstruction_error > threshold",
    )
    _assert(
        isinstance(res_pure.per_feature_errors, list) and len(res_pure.per_feature_errors) == N_FEATURES,
        f"per_feature_errors contains all {N_FEATURES} features",
    )
    mse_values = [item["mse"] for item in (res_pure.per_feature_errors or [])]
    _assert(
        mse_values == sorted(mse_values, reverse=True),
        "per_feature_errors sorted descending by mse",
    )
    _assert(
        [item["feature"] for item in res_pure.feature_vector] == FEATURE_NAMES,
        "feature_vector preserves exact FEATURE_NAMES order",
    )

    # Verify exact numerical equivalence with record_observation on the same 10-step input
    with ad._window_lock:
        orig_window = [copy.deepcopy(item) for item in ad._window]
        orig_latest = copy.deepcopy(main_mod._latest_detection_result)

    try:
        reset_window()
        res_live = None
        for path, sc, ms in normal_window:
            res_live = record_observation(path, sc, ms)
        _assert(
            res_live is not None
            and abs(res_pure.reconstruction_error - res_live.reconstruction_error) < 1e-12,
            "evaluate_observation_window MSE matches record_observation MSE",
            f"pure={res_pure.reconstruction_error}, live={getattr(res_live, 'reconstruction_error', None)}",
        )
    finally:
        with ad._window_lock:
            ad._window.clear()
            ad._window.extend(orig_window)
            main_mod._latest_detection_result = orig_latest


def test_window_length_validation() -> None:
    print("\n[TEST 2] Window length validation (<10, >10, non-sequence)")
    sample = ("/products/", 200, 25.0)

    for count in (0, 1, WINDOW_SIZE - 1):
        res = evaluate_observation_window([sample] * count)
        _assert(
            res.window_ready is False
            and res.is_anomaly is False
            and res.reconstruction_error is None
            and bool(res.error_message),
            f"Rejects length {count} (< {WINDOW_SIZE}) without zero-padding",
            f"result={res}",
        )

    for count in (WINDOW_SIZE + 1, WINDOW_SIZE + 10):
        res = evaluate_observation_window([sample] * count)
        _assert(
            res.window_ready is False
            and res.is_anomaly is False
            and res.reconstruction_error is None
            and bool(res.error_message),
            f"Rejects length {count} (> {WINDOW_SIZE})",
            f"result={res}",
        )

    for bad_container in (None, "not-a-window", {"path": "/health"}):
        res = evaluate_observation_window(bad_container)  # type: ignore[arg-type]
        _assert(
            res.window_ready is False and res.is_anomaly is False and bool(res.error_message),
            f"Rejects non-sequence input ({type(bad_container).__name__})",
        )


def test_normal_and_anomalous_windows() -> None:
    print("\n[TEST 3] Normal vs anomalous window evaluation")
    normal_window = _build_normal_window()
    res_norm = evaluate_observation_window(normal_window)
    _assert(
        res_norm.error_message is None and res_norm.window_ready is True,
        "Normal window runs cleanly",
        f"err={res_norm.error_message}",
    )
    _assert(
        res_norm.is_anomaly is False,
        f"Normal window below threshold (mse={res_norm.reconstruction_error:.6f} <= {res_norm.threshold:.6f})",
        f"mse={res_norm.reconstruction_error}, threshold={res_norm.threshold}",
    )

    anom_window = _build_anomalous_window()
    res_anom = evaluate_observation_window(anom_window)
    _assert(
        res_anom.error_message is None and res_anom.window_ready is True,
        "Anomalous window runs cleanly",
        f"err={res_anom.error_message}",
    )
    _assert(
        res_anom.is_anomaly is True
        and res_anom.reconstruction_error is not None
        and res_anom.reconstruction_error > res_anom.threshold,
        f"Anomalous window flagged above threshold (mse={res_anom.reconstruction_error:.6f})",
        f"mse={res_anom.reconstruction_error}, threshold={res_anom.threshold}",
    )


def test_invalid_inputs_and_status_semantics() -> None:
    print("\n[TEST 4] Invalid path, latency, status_code, and connection-error semantics")
    valid_base = [("/products/", 200, 22.0) for _ in range(WINDOW_SIZE - 1)]

    # Invalid paths
    for bad_path in (None, "", "   ", "?foo=bar", "products", "/bad\npath", 123):
        res = evaluate_observation_window(valid_base + [(bad_path, 200, 20.0)])  # type: ignore[list-item]
        _assert(
            res.window_ready is False and res.is_anomaly is False and bool(res.error_message),
            f"Rejects invalid path {bad_path!r}",
        )

    # Invalid response times
    for bad_rt in (None, -0.01, -50.0, float("nan"), float("inf"), float("-inf"), True, "12.5"):
        res = evaluate_observation_window(valid_base + [("/products/", 200, bad_rt)])  # type: ignore[list-item]
        _assert(
            res.window_ready is False and res.is_anomaly is False and bool(res.error_message),
            f"Rejects invalid response_time_ms {bad_rt!r}",
        )

    # Generic broken log (None path + None status + None latency) must NOT become connection error
    res_broken = evaluate_observation_window(valid_base + [(None, None, None)])  # type: ignore[list-item]
    _assert(
        res_broken.window_ready is False and bool(res_broken.error_message),
        "Rejects incomplete log (None, None, None) rather than treating as connection error",
    )

    # Invalid status codes
    for bad_sc in ("200", True, 99, 600):
        res = evaluate_observation_window(valid_base + [("/products/", bad_sc, 20.0)])  # type: ignore[list-item]
        _assert(
            res.window_ready is False and bool(res.error_message),
            f"Rejects invalid status_code {bad_sc!r}",
        )

    # Valid status_code=None with valid path & response_time_ms preserves connection-error feature
    res_conn = evaluate_observation_window(valid_base + [("/orders/", None, 2500.0)])
    _assert(
        res_conn.error_message is None and res_conn.window_ready is True,
        "Valid (path, None, response_time_ms) preserves connection-error inference",
        f"err={res_conn.error_message}",
    )
    fv_map = {item["feature"]: item["value"] for item in res_conn.feature_vector}
    _assert(
        fv_map.get("is_connection_error") == 1 and fv_map.get("status_other") == 1,
        "status_code=None maps to is_connection_error=1 and status_other=1",
    )


def test_artifact_unavailable_handling() -> None:
    print("\n[TEST 5] Artifact unavailable safe fallback")
    normal_window = _build_normal_window()

    orig_loaded = ad._artifacts_loaded
    orig_error = ad._load_error
    orig_model = ad._model
    orig_scaler = ad._scaler
    try:
        ad._artifacts_loaded = False
        ad._load_error = "Simulated missing artifact"
        ad._model = None
        ad._scaler = None

        with patch.object(ad, "_load_artifacts", return_value=None):
            res = evaluate_observation_window(normal_window)

        _assert(isinstance(res, AnomalyResult), "Returns AnomalyResult when artifacts unavailable")
        _assert(res.window_ready is False, "window_ready is False when artifacts unavailable")
        _assert(res.is_anomaly is False, "is_anomaly is False when artifacts unavailable")
        _assert(res.reconstruction_error is None, "reconstruction_error is None when artifacts unavailable")
        _assert(
            res.error_message == "Simulated missing artifact",
            "error_message propagates artifact load error safely",
            f"got {res.error_message}",
        )
    finally:
        ad._artifacts_loaded = orig_loaded
        ad._load_error = orig_error
        ad._model = orig_model
        ad._scaler = orig_scaler


def test_live_state_isolation() -> None:
    print("\n[TEST 6] Live _window and _latest_detection_result isolation")
    normal_window = _build_normal_window()
    anom_window = _build_anomalous_window()

    with ad._window_lock:
        orig_window = [copy.deepcopy(item) for item in ad._window]
        orig_latest = copy.deepcopy(main_mod._latest_detection_result)
    try:
        # 1) Empty rolling window stays empty
        reset_window()
        sentinel = {"window_ready": False, "is_anomaly": False, "marker": "preserve-me"}
        main_mod._latest_detection_result = copy.deepcopy(sentinel)

        evaluate_observation_window(normal_window)
        evaluate_observation_window(anom_window)
        evaluate_observation_window([("/bad", 200, 10.0)])  # invalid length

        status_empty = get_detector_status()
        _assert(
            status_empty["window_size"] == 0 and status_empty["window_ready"] is False,
            "Empty _window remains size 0 and window_ready=False after evaluate_observation_window",
            f"status={status_empty}",
        )
        _assert(
            main_mod._latest_detection_result == sentinel,
            "_latest_detection_result remains completely unchanged (empty window phase)",
        )

        # 2) Partial rolling window (3 items) keeps exact snapshot
        for idx in range(3):
            record_observation("/products/", 200, 20.0 + idx)

        with ad._window_lock:
            partial_before = list(ad._window)

        evaluate_observation_window(anom_window)
        with ad._window_lock:
            partial_after = list(ad._window)

        _assert(
            partial_after == partial_before and len(partial_after) == 3,
            "Partially filled _window (3 items) retains identical contents",
        )
        _assert(
            get_detector_status()["window_ready"] is False,
            "detector_ready/window_ready stays False during warmup",
        )

        # 3) Full rolling window (10 items) keeps exact snapshot
        for idx in range(7):
            record_observation("/health", 200, 12.0 + idx)

        with ad._window_lock:
            full_before = list(ad._window)

        evaluate_observation_window(anom_window)
        with ad._window_lock:
            full_after = list(ad._window)

        _assert(
            full_after == full_before and len(full_after) == WINDOW_SIZE,
            "Full _window (10 items) retains identical contents",
        )
        _assert(
            main_mod._latest_detection_result == sentinel,
            "_latest_detection_result remains unchanged across all pure window evaluations",
        )
    finally:
        with ad._window_lock:
            ad._window.clear()
            ad._window.extend(orig_window)
            main_mod._latest_detection_result = orig_latest


def run_all_tests() -> int:
    print("=" * 64)
    print("  STAGE A — PURE WINDOW INFERENCE TEST SUITE")
    print("=" * 64)

    test_exact_10_observations_and_equivalence()
    test_window_length_validation()
    test_normal_and_anomalous_windows()
    test_invalid_inputs_and_status_semantics()
    test_artifact_unavailable_handling()
    test_live_state_isolation()

    print("\n" + "=" * 64)
    total = _passed + _failed
    if _failed == 0:
        print(f"  ALL {total} TESTS PASSED ({_passed} passed, 0 failed)")
    else:
        print(f"  {_failed}/{total} TESTS FAILED: {_failed_names}")
    print("=" * 64)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_all_tests())
