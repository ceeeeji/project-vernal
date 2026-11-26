"""CLI only: python -m app.monitor (never exposed as an HTTP endpoint)."""
from datetime import datetime,timezone
from sqlalchemy.orm import Session
from app.database import get_engine
from app.monitoring import run_monitor,PHT

def main():
    at=datetime.now(timezone.utc)
    try:
        with Session(get_engine()) as db, db.begin():
            scanned,rows,new=run_monitor(db,at)
        print(f'IT 107 Monitoring Report - {at.astimezone(PHT):%Y-%m-%d %H:%M:%S} PHT')
        print(f'Scanned: {scanned:,} events (last 24 hours)')
        for row in rows:
            # repr escapes control characters, including attacker-supplied text.
            print(f'[{row["severity"]}] {row["pattern"]} {row["target"]!r} {row["details"]}')
        print(f'New flags written: {new}   Already flagged today: {len(rows)-new}')
        return 0
    except Exception:
        print('Monitoring unavailable. Check database configuration and migration.')
        return 1
if __name__=='__main__': raise SystemExit(main())
