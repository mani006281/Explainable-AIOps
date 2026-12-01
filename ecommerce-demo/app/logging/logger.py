import contextvars
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


LOG_DIR = Path(__file__).resolve().parents[2] / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOG_DIR / "ecommerce.log"

_request_id_var: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "aiops_request_id",
    default=None,
)


def get_request_id() -> Optional[str]:
    """Return the active request_id from the current execution context."""
    return _request_id_var.get()


def set_request_id(request_id: Optional[str]) -> contextvars.Token:
    """Bind request_id to the current execution context and return a reset token."""
    return _request_id_var.set(request_id)


def reset_request_id(token: contextvars.Token) -> None:
    """Restore the previous request_id context using the given token."""
    _request_id_var.reset(token)


class JsonFormatter(logging.Formatter):

    def format(self, record: logging.LogRecord) -> str:
        active_request_id = getattr(record, "request_id", None) or get_request_id()
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "service": "ecommerce-demo",
            "event": getattr(
                record,
                "event",
                "application_event",
            ),
            "request_id": active_request_id,
            "method": getattr(record, "method", None),
            "path": getattr(record, "path", None),
            "status_code": getattr(
                record,
                "status_code",
                None,
            ),
            "response_time_ms": getattr(
                record,
                "response_time_ms",
                None,
            ),
            "message": record.getMessage(),
            "context": getattr(record, "context", None),
        }

        # Include traceback details when an exception is logged.
        if record.exc_info:
            log_data["exception"] = self.formatException(
                record.exc_info
            )

        return json.dumps(log_data)


def get_logger(name: str = "ecommerce-demo") -> logging.Logger:

    logger = logging.getLogger(name)

    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)

    formatter = JsonFormatter()

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    file_handler = logging.FileHandler(
        LOG_FILE,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)

    logger.propagate = False

    return logger