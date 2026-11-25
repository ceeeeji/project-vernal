from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from pydantic import ValidationError

from app.registration_validation import RegistrationCore, password_strength


def valid_payload():
    return {
        "first_name": "Juan",
        "family_name": "Santos",
        "birthdate": "1999-06-15",
        "email": "EXAMPLE@EXAMPLE.COM",
        "username": "Juan2026",
        "password": "A-LongerPassword123!",
        "password_confirmation": "A-LongerPassword123!",
        "security_questions": [
            {"question_number": 1, "answer": "Bantay"},
            {"question_number": 3, "answer": "Juan Carlos"},
            {"question_number": 8, "answer": "Adobo"},
        ],
        "privacy_consent": True,
    }


def test_valid_registration_core():
    request = RegistrationCore.model_validate(valid_payload())
    assert request.username == "juan2026"
    assert request.email == "example@example.com"
    assert request.birthdate.year == 1999


@pytest.mark.parametrize("field,value,expected", [
    ("first_name", "juan", "must be capital"),
    ("first_name", "JUAN", "all capital"),
    ("first_name", "Juaaan", "Three consecutive"),
    ("first_name", "Ju4n", "Numbers are not allowed"),
    ("family_name", "San  Tos", "Double or surrounding spaces"),
    ("username", "1johnny", "6–20"),
    ("username", "john_123", "6–20"),
    ("password", "alllowercase", "weak"),
    ("privacy_consent", False, "Privacy Notice"),
])
def test_invalid_core_fields(field, value, expected):
    payload = valid_payload()
    payload[field] = value
    with pytest.raises(ValidationError, match=expected):
        RegistrationCore.model_validate(payload)


def test_minor_rejected():
    today = datetime.now(ZoneInfo("Asia/Manila")).date()
    payload = valid_payload()
    payload["birthdate"] = today.replace(year=today.year - 17).isoformat()
    with pytest.raises(ValidationError, match="at least 18"):
        RegistrationCore.model_validate(payload)


def test_mismatched_passwords_rejected():
    payload = valid_payload()
    payload["password_confirmation"] = "AnotherPass123!"
    with pytest.raises(ValidationError, match="Passwords do not match"):
        RegistrationCore.model_validate(payload)


def test_repeated_auth_question_rejected():
    payload = valid_payload()
    payload["security_questions"][1]["question_number"] = 1
    with pytest.raises(ValidationError, match="three different"):
        RegistrationCore.model_validate(payload)


def test_weak_medium_strong_policy():
    assert password_strength("short") == "Weak"
    assert password_strength("lowercase123") == "Medium"
    assert password_strength("LongerPassword123!") == "Strong"


def test_password_not_exposed_by_model_repr():
    text = repr(RegistrationCore.model_validate(valid_payload()))
    assert "A-LongerPassword123!" not in text


def test_password_absent_from_validation_error_text():
    payload = valid_payload()
    payload["password_confirmation"] = "Different123!"
    with pytest.raises(ValidationError) as exc:
        RegistrationCore.model_validate(payload)
    assert payload["password"] not in str(exc.value)
    assert payload["password_confirmation"] not in str(exc.value)


def test_obsolete_fields_are_rejected_not_silently_used():
    payload = valid_payload()
    payload["id_number"] = "2026-0147"
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        RegistrationCore.model_validate(payload)


def test_age_is_derived_from_birthdate_not_accepted_as_input():
    payload = valid_payload()
    payload["age"] = 50
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        RegistrationCore.model_validate(payload)
