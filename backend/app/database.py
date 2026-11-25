"""PostgreSQL connectivity only: no tables or application features yet."""
from functools import lru_cache

from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, Engine

from app.config import Settings


def database_url(settings: Settings) -> URL:
    """Construct a safe SQLAlchemy URL (including passwords with punctuation)."""
    if settings.db_password is None or not settings.db_password.get_secret_value():
        raise RuntimeError("DB_PASSWORD is missing from backend/.env")

    return URL.create(
        drivername="postgresql+psycopg",
        username=settings.db_user,
        password=settings.db_password.get_secret_value(),
        host=settings.db_host,
        port=settings.db_port,
        database=settings.db_name,
    )


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    return create_engine(
        database_url(Settings()),
        pool_pre_ping=True,
        hide_parameters=True,  # Avoid echoing sensitive SQL values in exceptions/logs.
        connect_args={"connect_timeout": 5},
    )


def check_database_connection() -> bool:
    """A simple read-only connectivity check; it does not create tables."""
    with get_engine().connect() as connection:
        return connection.scalar(text("SELECT 1")) == 1
