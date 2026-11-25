"""Fast, isolated tests of Google's reCAPTCHA v2 server verification.

httpx.MockTransport prevents network calls and keeps private keys out of tests.
"""
import asyncio
from urllib.parse import parse_qs

import httpx
from pydantic import SecretStr

from app.anti_bot import (
    _allowed_hostnames,
    is_honeypot_filled,
    verify_recaptcha_v2,
    verify_registration_antibot,
)
from app.config import Settings


def conf(**extra):
    return Settings(
        _env_file=None,
        captcha_provider="recaptcha",
        recaptcha_secret_key=SecretStr("test-secret-not-real"),
        recaptcha_allowed_hostnames="localhost,vernal.example",
        **extra,
    )


def google_response(payload, status_code=200):
    def handler(request: httpx.Request):
        assert request.method == "POST"
        assert request.url == "https://www.google.com/recaptcha/api/siteverify"
        body = parse_qs(request.content.decode())
        assert body["secret"] == ["test-secret-not-real"]
        assert body["response"] == ["test-response-token"]
        return httpx.Response(status_code, json=payload)
    return httpx.MockTransport(handler)


def check(payload, *, status_code=200, cfg=None):
    async def run():
        async with httpx.AsyncClient(
            transport=google_response(payload, status_code)
        ) as client:
            return await verify_recaptcha_v2(
                "test-response-token", settings=cfg or conf(), client=client,
            )
    return asyncio.run(run())


def test_success_localhost():
    assert check({"success": True, "hostname": "localhost"})


def test_success_deployment_hostname():
    assert check({"success": True, "hostname": "vernal.example"})


def test_wrong_domain_rejected_even_when_success():
    assert not check({"success": True, "hostname": "attacker.example"})


def test_missing_hostname_rejected():
    assert not check({"success": True})


def test_rejected_token():
    assert not check({"success": False, "hostname": "localhost"})


def test_expired_replayed_token_rejected():
    assert not check({
        "success": False, "hostname": "localhost",
        "error-codes": ["timeout-or-duplicate"],
    })


def test_critical_google_over_quota_success_rejected():
    assert not check({
        "success": True, "hostname": "localhost",
        "error-codes": ["Over free quota."], "score": 0.9,
    })


def test_verification_http_failure():
    assert not check({"success": True, "hostname": "localhost"}, status_code=503)


def test_missing_secret_fails_closed():
    async def run():
        config = Settings(_env_file=None, recaptcha_secret_key=None)
        return await verify_recaptcha_v2("test-response-token", settings=config)
    assert asyncio.run(run()) is False


def test_missing_or_empty_token_fails_closed_without_network():
    async def run():
        return (
            await verify_recaptcha_v2("", settings=conf()),
            await verify_recaptcha_v2(None, settings=conf()),
            await verify_recaptcha_v2("x" * 8193, settings=conf()),
        )
    assert asyncio.run(run()) == (False, False, False)


def test_invalid_allowlist_fails_closed_without_network():
    config = Settings(
        _env_file=None,
        recaptcha_secret_key=SecretStr("test-secret-not-real"),
        recaptcha_allowed_hostnames="https://localhost:3000",
    )
    assert not asyncio.run(verify_recaptcha_v2("test-response-token", settings=config))


def test_allowlist_parser_disallows_urls_and_port_numbers():
    assert _allowed_hostnames(" localhost, https://bad.test,ok.example:3000,OK.example ") == {
        "localhost", "ok.example"
    }


def test_honeypot_empty_is_valid():
    assert not is_honeypot_filled("")
    assert not is_honeypot_filled(None)


def test_honeypot_whitespace_is_filled():
    assert is_honeypot_filled(" ")
    assert is_honeypot_filled("https://spam.example")


def test_registration_honeypot_stops_verification_before_network():
    async def run():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda request: (_ for _ in ()).throw(
                    AssertionError("Never call Google if honeypot filled")
                )
            )
        ) as client:
            return await verify_registration_antibot(
                "test-response-token",
                website="spam",
                settings=conf(),
                client=client,
            )
    assert asyncio.run(run()) is False


def test_registration_verifies_captcha_if_honeypot_empty():
    async def run():
        async with httpx.AsyncClient(
            transport=google_response({"success": True, "hostname": "localhost"})
        ) as client:
            return await verify_registration_antibot(
                "test-response-token",
                website="",
                settings=conf(),
                client=client,
            )
    assert asyncio.run(run()) is True


def test_network_exception_rejected():
    def handler(request):
        raise httpx.ConnectError("network unreachable", request=request)
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await verify_recaptcha_v2(
                "test-response-token", settings=conf(), client=client,
            )
    assert not asyncio.run(run())


def test_non_json_response_rejected():
    async def run():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(200, text="<bad-json>")
            )
        ) as client:
            return await verify_recaptcha_v2(
                "test-response-token", settings=conf(), client=client,
            )
    assert not asyncio.run(run())
