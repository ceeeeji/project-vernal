"""Read-only local diagnostic. Run from backend: python -m app.check_login_policy."""
from sqlalchemy.orm import Session
from app.config import Settings
from app.database import get_engine
from app.security_policy import read_security_policy


def main() -> int:
    try:
        settings = Settings()
        with Session(get_engine()) as db:
            policy = read_security_policy(db, settings)
        print(f'Environment: {settings.app_env}')
        print(f'Demo allowed: {policy.available}')
        print(f'Demo enabled: {policy.enabled}')
        print(f'Configured demo IP threshold: {policy.demo_ip_failure_threshold}')
        print(f'Effective IP threshold: {policy.ip_failure_threshold}')
        print(f'IP counting window: {policy.timers.ip_failure_window_seconds}s')
        print(f'IP ban duration: {policy.timers.ip_block_seconds}s')
        print(f'Fresh three-attempt cycle after expired IP ban: {policy.fresh_attempt_cycle}')
        print('Account lockout durations: ' + '/'.join(str(getattr(policy.timers, f'lockout_tier{i}_seconds')) for i in (1, 2, 3)) + 's')
        print(f'OTP lifetime: {policy.timers.otp_expiration_seconds}s')
        print(f'OTP resend cooldown: {policy.timers.otp_resend_cooldown_seconds}s')
        print(f'Session idle timeout: {policy.timers.session_idle_seconds}s')
        return 0
    except Exception:
        print('Could not read the effective login policy. Check the database connection and migration; no secrets displayed.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
