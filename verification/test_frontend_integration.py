from datetime import datetime, timedelta, timezone
import os, socket, subprocess, threading, time, sys
from pathlib import Path
import httpx, pytest, uvicorn
from playwright.sync_api import sync_playwright, expect
from sqlalchemy import select
from sqlalchemy.orm import Session

FRONTEND = Path(__file__).resolve().parents[1]
BACKEND = Path(
    os.environ.get("VERNAL_TEST_BACKEND_DIR", FRONTEND / "backend")
).resolve()
sys.path[:0] = [str(BACKEND), str(BACKEND / "tests")]
from app.main import app
from app.models import OtpChallenge, User, VaultNote
from test_registration_api import context
from test_login_security import login_context
from test_login_api import live
from test_remaining_features import final


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def ui(final, tmp_path):
    a, n = port(), port()
    upstream = "http://127.0.0.1:" + str(a)
    origin = "http://127.0.0.1:" + str(n)
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=a, log_level="error", lifespan="off")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    env = dict(os.environ, VERNAL_API_ORIGIN=upstream, NEXT_TELEMETRY_DISABLED="1")
    with (tmp_path / "next.log").open("a") as log:
        proc = subprocess.Popen(
            [
                "node",
                "node_modules/next/dist/bin/next",
                "start",
                "-H",
                "127.0.0.1",
                "-p",
                str(n),
            ],
            cwd=FRONTEND,
            env=env,
            stdout=log,
            stderr=log,
        )
        try:
            with httpx.Client(trust_env=False) as h:
                for _ in range(100):
                    try:
                        if h.get(origin + "/api/auth/csrf").status_code == 200:
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("Frontend/backend did not start")
            with sync_playwright() as pw:
                browser = pw.chromium.launch(
                    executable_path=os.getenv("VERNAL_TEST_BROWSER"),
                    args=["--no-sandbox", "--disable-dev-shm-usage"],
                )
                page = browser.new_page(base_url=origin)
                page.set_default_timeout(10000)
                page.clock.install()
                page.route(
                    "https://challenges.cloudflare.com/**",
                    lambda r: r.fulfill(
                        content_type="application/javascript",
                        body="""window.turnstile={render(el,o){(window.actions??=[]).push(o.action);o.callback(o.action==='login'?'fake-token':'valid');return 'widget'},remove(){}};window.vernalTurnstileReady()""",
                    ),
                )
                yield page
                browser.close()
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            server.should_exit = True
            thread.join(5)


def submit(page, label):
    page.get_by_role("button", name=label, exact=True).click()


def login(page, mail):
    page.goto("/login")
    page.locator("#username").fill("testuser")
    page.locator("#password").fill("ExamplePassword123!")
    submit(page, "Log in")
    page.wait_for_url("**/verify/login")
    page.get_by_label("Verification code").fill(mail[-1][2])
    submit(page, "Verify and continue")
    page.wait_for_url("**/vault")
    expect(page.get_by_role("button", name="Private note")).to_be_visible()


def test_recover_and_change(ui, final):
    p = ui
    _, engine, uid, mail, alerts, patch = final
    codes = iter(["000012", "000034"])
    patch.setattr("app.otp_security.generate_otp", lambda: next(codes))
    p.goto("/login")
    p.locator("#username").fill("testuser")
    p.locator("#password").fill("incorrect")
    assert p.get_by_role("link", name="Forgot password?").count() == 0
    for n in range(2):
        with p.expect_response(
            lambda r: r.url.endswith("/api/auth/login") and r.status == 401
        ):
            submit(p, "Log in")
    p.get_by_role("link", name="Forgot password?").click()
    p.locator("#recovery-user").fill("testuser")
    with p.expect_response(
        lambda r: r.url.endswith("/api/auth/forgot-password")
    ) as begin:
        submit(p, "Continue")
    assert begin.value.status == 200, (begin.value.status, begin.value.text())
    p.locator("#question").select_option("1")
    p.locator("#answer").fill("Answer")
    p.locator("#answer-again").fill("wrong")
    submit(p, "Continue")
    expect(p.locator("main [role=alert]")).to_contain_text("do not match")
    p.locator("#answer-again").fill("Answer")
    with p.expect_response(lambda r: r.url.endswith("/recovery/answer")) as first:
        submit(p, "Continue")
    expect(p.get_by_label("Verification code")).to_be_visible()
    assert p.get_by_role("button", name="Resend in", exact=False).is_disabled()
    # Advance both isolated clocks past the provider's returned cooldown.
    with Session(engine) as db, db.begin():
        for row in db.scalars(select(OtpChallenge)):
            row.created_at = datetime.now(timezone.utc) - timedelta(seconds=70)
    p.clock.fast_forward(61_000)
    submit(p, "Resend code")
    with p.expect_response(lambda r: r.url.endswith("/recovery/resend")) as second:
        submit(p, "Send new code")
    expect(p.get_by_role("status").filter(has_text="latest email")).to_be_visible()
    assert first.value.json()["challenge_id"] != second.value.json()["challenge_id"]
    assert "password_reset_resend" in p.evaluate("window.actions")
    assert mail[-1][2] == "000034"
    p.get_by_label("Verification code").fill(mail[-1][2])
    submit(p, "Verify code")
    p.wait_for_url("**/reset-password")
    expect(p.locator("#new-password")).to_be_visible()
    # Grant remains authorized on a full document refresh.
    p.reload()
    p.locator("#new-password").fill("ExamplePassword123!")
    p.locator("#confirm").fill("ExamplePassword123!")
    submit(p, "Save new password")
    expect(p.locator("main [role=alert]")).to_contain_text("cannot reuse")
    p.locator("#new-password").fill("NewPassword123!")
    p.locator("#confirm").fill("NewPassword123!")
    submit(p, "Save new password")
    expect(p.get_by_role("heading", name="Password changed")).to_be_visible()
    p.wait_for_url("**/login")
    assert p.request.get("/api/auth/recovery/status").status == 401
    p.goto("/reset-password")
    p.wait_for_url("**/forgot-password")


def test_private_note_and_access(ui, final):
    p = ui
    _, engine, uid, mail, _, _ = final
    assert p.request.get("/api/vault/note").status == 401
    assert p.request.get("/api/admin/monitoring").status == 401
    login(p, mail)
    doc = p.request.get("/vault")
    assert (
        doc.headers["x-frame-options"] == "DENY"
        and "no-store" in doc.headers["cache-control"]
    )
    assert (
        doc.headers["x-content-type-options"] == "nosniff"
        and doc.headers["referrer-policy"] == "no-referrer"
    )
    assert p.request.get("/api/admin/monitoring").status == 403
    p.goto("/admin/monitoring")
    expect(
        p.get_by_role("heading", name="Administrator access required")
    ).to_be_visible()
    p.goto("/vault")
    submit(p, "Private note")
    field = p.get_by_label("Note contents")
    expect(field).to_have_value("")
    field.fill("Private test message")
    submit(p, "Save note")
    expect(p.get_by_text("Note saved.", exact=True)).to_be_visible()
    with Session(engine) as db:
        assert "Private test message" not in db.get(VaultNote, uid).ciphertext
    submit(p, "Close dialog")
    submit(p, "Private note")
    expect(field).to_have_value("Private test message")
    field.fill("Edited")
    submit(p, "Save note")
    expect(p.get_by_text("Note saved.", exact=True)).to_be_visible()
    assert p.request.get("/api/vault/note").json()["note"] == "Edited"
    submit(p, "Clear saved note")
    submit(p, "Confirm clear")
    expect(p.get_by_text("Note cleared.", exact=True)).to_be_visible()
    assert p.request.get("/api/vault/note").json()["note"] == ""
    assert (
        p.request.put("/api/vault/note", data={"note": "invalid proof"}).status == 403
    )


def test_passive_monitoring(ui, final):
    p = ui
    _, engine, uid, mail, _, _ = final
    with Session(engine) as db, db.begin():
        db.get(User, uid).role = "admin"
    login(p, mail)
    p.goto("/admin/monitoring")
    expect(p.get_by_role("heading", name="Today’s security summary")).to_be_visible()
    assert (
        p.locator(".sm-cards dd").count() == 7
        and p.locator(".sm-hours li").count() == 24
    )
    p.get_by_label("IP address", exact=True).fill("invalid")
    submit(p, "Apply filters")
    expect(p.locator("main [role=alert]")).to_contain_text("Invalid IP")
    p.get_by_label("IP address", exact=True).fill("")
    p.get_by_label("Event type").fill("LOGIN_SUCCESS")
    p.get_by_label("Username").fill("testuser")
    with p.expect_response(
        lambda r: "/api/admin/monitoring?" in r.url and "LOGIN_SUCCESS" in r.url
    ) as q:
        submit(p, "Apply filters")
    assert q.value.json()["recent_events"][0]["event_type"] == "LOGIN_SUCCESS"
    expect(p.get_by_text("LOGIN_SUCCESS", exact=True)).to_be_visible()
    idle = p.request.get("/api/auth/me").json()["idle_expires_at"]
    events = []
    p.on("request", lambda r: events.append(r.url))
    with p.expect_response(
        lambda r: "/api/admin/monitoring?" in r.url and r.status == 200
    ):
        p.clock.fast_forward(61000)
    assert not any("/session/activity" in u for u in events)
    assert p.request.get("/api/auth/me").json()["idle_expires_at"] == idle


def test_registration_and_activation(ui, context):
    p = ui
    p.goto("/register")
    assert p.locator("#name_extension").is_disabled()
    for key, value in [
        ("first_name", "Juan"),
        ("family_name", "Reyes"),
        ("birthdate", "2000-04-12"),
    ]:
        p.locator("#" + key).fill(value)
    submit(p, "Continue")
    for key, value in [
        ("username", "juan123"),
        ("email", "juan@example.org"),
        ("password", "ValidPassword123!"),
        ("password_confirmation", "ValidPassword123!"),
    ]:
        p.locator("#" + key).fill(value)
    submit(p, "Continue")
    for i, answer in enumerate(["Bantay", "James", "Teacher"]):
        p.locator(f'[id="security_questions.{i}.question_number"]').select_option(
            str(i + 1)
        )
        p.locator(f'[id="security_questions.{i}.answer"]').fill(answer)
    p.locator("#privacy_consent").check()
    submit(p, "Create account")
    p.wait_for_url("**/verify/registration")
    p.reload()
    p.get_by_label("Verification code").fill(context[2][-1][2])
    submit(p, "Verify email")
    expect(p.get_by_role("heading", name="Account activated")).to_be_visible()


def test_demo_mode_idle_warning_and_expiry(ui, final):
    from app.models import SecurityDemoConfig
    from app.registration_api import get_settings

    p = ui
    _, engine, uid, mail, _, _ = final
    settings = app.dependency_overrides[get_settings]()
    settings.app_env = "development"
    settings.allow_security_demo_mode = True
    SecurityDemoConfig.__table__.create(engine)
    with Session(engine) as db, db.begin():
        db.add(SecurityDemoConfig(id=1, enabled=True, session_idle_seconds=10))
        db.get(User, uid).role = "admin"
    login(p, mail)
    p.goto("/admin/security-configuration")
    expect(p.get_by_role("button", name="Set all to 10 seconds")).to_be_visible()
    expect(p.get_by_role("button", name="Stay signed in")).to_be_visible(timeout=12000)
    p.wait_for_url("**/login", timeout=8000)
    assert p.request.get("/api/admin/monitoring").status == 401


def test_recovery_obeys_server_retry_after(ui, final):
    from app.models import IpBlock

    p = ui
    _, engine, _, _, _, _ = final
    now = datetime.now(timezone.utc)
    with Session(engine) as db, db.begin():
        db.add(
            IpBlock(
                ip_address="127.0.0.1",
                failure_count=10,
                window_started_at=now,
                blocked_until=now + timedelta(seconds=35),
            )
        )
    p.goto("/forgot-password")
    p.locator("#recovery-user").fill("testuser")
    with p.expect_response(
        lambda r: r.url.endswith("/api/auth/forgot-password")
    ) as call:
        submit(p, "Continue")
    assert call.value.status == 429 and int(call.value.headers["retry-after"]) > 0
    expect(p.get_by_role("button", name="Try again in", exact=False)).to_be_disabled()
