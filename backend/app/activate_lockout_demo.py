"""Explicit local development operator command; does not reset failure history."""
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.config import Settings
from app.database import get_engine
from app.models import ActivityLog, SecurityDemoConfig
from app.security_policy import SecurityTimers, demo_allowed, read_security_policy


def activate(db: Session, settings: Settings):
    if not demo_allowed(settings) or settings.demo_ip_failure_threshold != 3:
        raise ValueError('Requires permitted development mode and a demo threshold of 3.')
    row = db.scalar(select(SecurityDemoConfig).where(SecurityDemoConfig.id == 1).with_for_update())
    if row is None:
        raise ValueError('Security demo configuration is missing.')
    before = {'enabled': row.enabled, 'demo_timers': {name: getattr(row, name) for name in SecurityTimers.model_fields}}
    values = SecurityTimers(otp_resend_cooldown_seconds=10,
                            lockout_tier1_seconds=10, lockout_tier2_seconds=10,
                            lockout_tier3_seconds=10, ip_block_seconds=10)
    after = {'enabled': True, 'demo_timers': values.model_dump()}
    if before != after:
        row.enabled = True
        for name, value in after['demo_timers'].items():
            setattr(row, name, value)
        db.add(ActivityLog(event_type='LOCAL_DEMO_LOCKOUT_CONFIGURED',
                           details={'before': before, 'after': after, 'source': 'local_cli'}))
        db.flush()
    return read_security_policy(db, settings)


def main() -> int:
    try:
        settings = Settings()
        if not demo_allowed(settings) or settings.demo_ip_failure_threshold != 3:
            print('Not applied. Require APP_ENV=development, ALLOW_SECURITY_DEMO_MODE=true, DEMO_IP_FAILURE_THRESHOLD=3.')
            return 1
        with Session(get_engine()) as db, db.begin():
            policy = activate(db, settings)
        print('Development lockout demo enabled.')
        print(f'Effective IP threshold: {policy.ip_failure_threshold}')
        print(f'IP counting window: {policy.timers.ip_failure_window_seconds}s')
        print(f'IP ban duration: {policy.timers.ip_block_seconds}s')
        print('Account lockout durations: 10/10/10s')
        print('Existing failure history and restrictions were not reset.')
        return 0
    except Exception:
        print('Could not apply the demo profile. Check database connectivity and migration; no secrets displayed.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
