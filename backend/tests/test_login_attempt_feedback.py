"""Public attempt feedback is IP-wide, never an account-existence indicator."""
import pytest
from test_login_api import live, login
from test_login_security import login_context
from test_registration_api import context
from test_dynamic_security_timers import seed

@pytest.mark.parametrize("identifiers", [("testuser", "test@example.com"), ("unknownuser", "unknown@example.com")])
def test_demo_feedback_and_retry(live, identifiers):
    client, engine, _, mail, _, _ = live
    settings = seed(engine, enabled=True, ip_block_seconds=10,
                    lockout_tier1_seconds=10, ip_failure_window_seconds=600)
    settings.demo_ip_failure_threshold = 3
    for identifier, expected in zip(identifiers, (2, 1)):
        response = login(client, username=identifier, password="WrongPassword123!")
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid username or password."}
        assert response.headers["X-IP-Attempts-Remaining"] == str(expected)
    response = login(client, username=identifiers[0], password="WrongPassword123!")
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "10"
    assert login(client).status_code == 429
    assert not mail


def test_normal_feedback_and_captcha(live):
    client, engine, _, _, _, _ = live
    settings = seed(engine, enabled=False)
    settings.demo_ip_failure_threshold = 3
    invalid = login(client, captcha_token="wrong")
    assert invalid.status_code == 400
    assert "X-IP-Attempts-Remaining" not in invalid.headers
    for identifier, expected in [("testuser", 9), ("unknownuser", 8)]:
        response = login(client, username=identifier, password="WrongPassword123!")
        assert response.status_code == 401
        assert response.headers["X-IP-Attempts-Remaining"] == str(expected)
