"""These are pure unit tests; no local PostgreSQL instance is required."""
import pytest

from app.config import Settings
from app.database import database_url


def test_database_url_preserves_password_with_special_characters():
    config = Settings(db_password="a@b:c/#?", _env_file=None)
    url = database_url(config)
    assert url.drivername == "postgresql+psycopg"
    assert url.database == "vernal_db"
    assert url.password == "a@b:c/#?"


def test_database_password_is_required():
    config = Settings(db_password=None, _env_file=None)
    with pytest.raises(RuntimeError, match="DB_PASSWORD is missing"):
        database_url(config)
