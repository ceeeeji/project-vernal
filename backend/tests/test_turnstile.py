"""Mocked Siteverify checks; no real keys or network calls."""
import asyncio
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import ValidationError

from app.anti_bot import verify_captcha, verify_registration_antibot
from app.config import Settings


def config(**changes):
    values = dict(captcha_provider="turnstile", turnstile_secret_key="fake-secret",
                  turnstile_allowed_hostnames="localhost,127.0.0.1",
                  recaptcha_secret_key="unused-fake-google-secret")
    values.update(changes)
    return Settings(_env_file=None, **values)


def check(payload, *, cfg=None, token="fake-token", action="registration", status=200, network_error=False):
    calls = []
    def handler(request):
        calls.append(request.url)
        assert str(request.url) == "https://challenges.cloudflare.com/turnstile/v0/siteverify"
        assert request.method == "POST"
        assert parse_qs(request.content.decode()) == {"secret": ["fake-secret"], "response": [token]}
        if network_error:
            raise httpx.ConnectError("simulated network error", request=request)
        return httpx.Response(status, json=payload) if payload is not None else httpx.Response(status, text="not JSON")
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await verify_captcha(token, expected_action=action, settings=cfg or config(), client=client)
    return asyncio.run(run()), len(calls)


GOOD = {"success": True, "hostname": "localhost", "action": "registration"}

@pytest.mark.parametrize("hostname", ["localhost", "127.0.0.1"])
def test_valid_hostname(hostname):
    assert check({**GOOD, "hostname": hostname}) == (True, 1)


def test_resend_action():
    assert check({**GOOD, "action": "registration_resend"}, action="registration_resend") == (True, 1)


@pytest.mark.parametrize("payload", [
    {**GOOD, "success": False}, {**GOOD, "success": 1},
    {**GOOD, "hostname": "attacker.example"}, {**GOOD, "hostname": None},
    {**GOOD, "action": "registration_resend"}, {**GOOD, "action": None},
    {**GOOD, "error-codes": ["timeout-or-duplicate"]},
    {"success": False, "error-codes": ["timeout-or-duplicate"]},
    {"success": True}, [], None,
])
def test_fail_closed_without_google_fallback(payload):
    assert check(payload) == (False, 1)


@pytest.mark.parametrize("token", [None, "", "x" * 2049])
def test_invalid_token_no_network(token):
    assert check(GOOD, token=token) == (False, 0)


@pytest.mark.parametrize("cfg", [config(turnstile_secret_key=None), config(turnstile_secret_key=""), config(turnstile_allowed_hostnames="https://localhost:3000")])
def test_missing_configuration_no_network(cfg):
    assert check(GOOD, cfg=cfg) == (False, 0)


def test_http_failure():
    assert check(GOOD, status=503) == (False, 1)


def test_network_failure():
    assert check(GOOD, network_error=True) == (False, 1)


def test_unknown_provider_rejected():
    with pytest.raises(ValidationError):
        config(captcha_provider="unknown")


def test_honeypot_skips_turnstile():
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: pytest.fail("unexpected network call"))) as client:
            return await verify_registration_antibot("fake-token", website="spam", settings=config(), client=client)
    assert asyncio.run(run()) is False
