"""Regression coverage for PostgreSQL RETURNING-based flag counts."""
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy.dialects import postgresql
from app.monitoring import run_monitor


@pytest.mark.parametrize('returned_ids,expected', [([11, 12], 2), ([None, None], 0), ([11, None], 1)])
def test_postgres_monitor_counts_returned_ids_not_rowcount(returned_ids, expected):
    at = datetime(2026, 11, 26, 0, 14, tzinfo=timezone.utc)
    off_hours = datetime(2026, 11, 25, 18, 0, tzinfo=timezone.utc)
    events = [SimpleNamespace(created_at=off_hours, event_type='LOGIN_SUCCESS', user_id=uuid4()) for _ in range(2)]
    db = MagicMock()
    db.get_bind.return_value.dialect.name = 'postgresql'
    db.scalars.return_value.all.return_value = events
    results = []
    for returned_id in returned_ids:
        result = MagicMock(rowcount=-1)
        result.scalar_one_or_none.return_value = returned_id
        results.append(result)
    db.execute.side_effect = results
    scanned, rows, new = run_monitor(db, at)
    assert scanned == len(rows) == 2
    assert new == expected
    assert len(rows) - new == 2 - expected
    for call in db.execute.call_args_list:
        sql = str(call.args[0].compile(dialect=postgresql.dialect()))
        assert 'ON CONFLICT ON CONSTRAINT uq_security_flag_daily DO NOTHING' in sql
        assert 'RETURNING security_flags.id' in sql
