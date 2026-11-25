"""Run from backend/: python -m app.check_db"""
from sqlalchemy.exc import SQLAlchemyError

from app.database import check_database_connection


def main() -> int:
    try:
        ok = check_database_connection()
    except (SQLAlchemyError, RuntimeError, OSError):
        # Never echo a connection URL, password, or verbose DB error to users.
        print("Database connection FAILED. Check PostgreSQL, your role, and backend/.env.")
        return 1
    if not ok:
        print("Database connection FAILED (unexpected database response).")
        return 1
    print("Database connection OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
