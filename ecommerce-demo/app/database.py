from dataclasses import dataclass
from pathlib import Path
import os

from dotenv import load_dotenv
from sqlalchemy import create_engine, text


# Load ecommerce-demo/.env
ENV_FILE = Path(__file__).resolve().parents[1] / ".env"
load_dotenv(ENV_FILE)


DEFAULT_POOL_RECYCLE: int = 1800
MIN_POOL_RECYCLE: int = 60
MAX_POOL_RECYCLE: int = 86400

DEFAULT_POOL_SIZE: int = 10
MIN_POOL_SIZE: int = 1
MAX_POOL_SIZE: int = 100

DEFAULT_MAX_OVERFLOW: int = 20
MIN_MAX_OVERFLOW: int = 0
MAX_MAX_OVERFLOW: int = 100

DEFAULT_POOL_TIMEOUT: int = 15
MIN_POOL_TIMEOUT: int = 1
MAX_POOL_TIMEOUT: int = 120

DEFAULT_CONNECT_TIMEOUT: int = 10
MIN_CONNECT_TIMEOUT: int = 1
MAX_CONNECT_TIMEOUT: int = 60


@dataclass(frozen=True)
class DatabasePoolConfig:
    """Validated bounded SQLAlchemy connection-pool and timeout settings."""

    pool_recycle: int = DEFAULT_POOL_RECYCLE
    pool_size: int = DEFAULT_POOL_SIZE
    max_overflow: int = DEFAULT_MAX_OVERFLOW
    pool_timeout: int = DEFAULT_POOL_TIMEOUT
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT


def _parse_int_env(
    name: str,
    default: int,
    *,
    min_value: int,
    max_value: int,
) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    cleaned = raw.strip()
    try:
        value = int(cleaned)
    except ValueError as exc:
        raise RuntimeError(f"Invalid integer environment variable {name}.") from exc
    if value < min_value or value > max_value:
        raise RuntimeError(
            f"Environment variable {name} must be between {min_value} and {max_value}."
        )
    return value


def load_database_pool_config() -> DatabasePoolConfig:
    """Load and validate bounded PostgreSQL pool and connection-timeout settings."""
    return DatabasePoolConfig(
        pool_recycle=_parse_int_env(
            "ECOMMERCE_DB_POOL_RECYCLE",
            DEFAULT_POOL_RECYCLE,
            min_value=MIN_POOL_RECYCLE,
            max_value=MAX_POOL_RECYCLE,
        ),
        pool_size=_parse_int_env(
            "ECOMMERCE_DB_POOL_SIZE",
            DEFAULT_POOL_SIZE,
            min_value=MIN_POOL_SIZE,
            max_value=MAX_POOL_SIZE,
        ),
        max_overflow=_parse_int_env(
            "ECOMMERCE_DB_MAX_OVERFLOW",
            DEFAULT_MAX_OVERFLOW,
            min_value=MIN_MAX_OVERFLOW,
            max_value=MAX_MAX_OVERFLOW,
        ),
        pool_timeout=_parse_int_env(
            "ECOMMERCE_DB_POOL_TIMEOUT",
            DEFAULT_POOL_TIMEOUT,
            min_value=MIN_POOL_TIMEOUT,
            max_value=MAX_POOL_TIMEOUT,
        ),
        connect_timeout=_parse_int_env(
            "ECOMMERCE_DB_CONNECT_TIMEOUT",
            DEFAULT_CONNECT_TIMEOUT,
            min_value=MIN_CONNECT_TIMEOUT,
            max_value=MAX_CONNECT_TIMEOUT,
        ),
    )


DATABASE_USER = os.getenv("ECOMMERCE_DB_USER")
DATABASE_PASSWORD = os.getenv("ECOMMERCE_DB_PASSWORD")
DATABASE_HOST = os.getenv("ECOMMERCE_DB_HOST", "localhost")
DATABASE_PORT = os.getenv("ECOMMERCE_DB_PORT", "5432")
DATABASE_NAME = os.getenv("ECOMMERCE_DB_NAME", "ecommerce_db")


if not DATABASE_USER or not DATABASE_PASSWORD:
    raise RuntimeError("E-commerce database credentials are not configured")


POOL_CONFIG = load_database_pool_config()

engine = create_engine(
    "postgresql+psycopg://",
    pool_pre_ping=True,
    pool_recycle=POOL_CONFIG.pool_recycle,
    pool_size=POOL_CONFIG.pool_size,
    max_overflow=POOL_CONFIG.max_overflow,
    pool_timeout=POOL_CONFIG.pool_timeout,
    connect_args={
        "user": DATABASE_USER,
        "password": DATABASE_PASSWORD,
        "host": DATABASE_HOST,
        "port": DATABASE_PORT,
        "dbname": DATABASE_NAME,
        "connect_timeout": POOL_CONFIG.connect_timeout,
    },
)


def dispose_database_engine() -> None:
    """Safely dispose checked-in connections on the default PostgreSQL engine."""
    engine.dispose()


def test_database_connection():
    with engine.connect() as connection:
        result = connection.execute(
            text("SELECT current_database();")
        )
        return result.scalar()