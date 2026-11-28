"""Server-side validation of vernal's *proposed* minimal registration fields.

The instructor has NOT yet approved omission of ID number/address/system-specific
fields; this module retains core security validation and may require revision.
"""
import re
from datetime import date, datetime
from typing import Annotated
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

_PHT = ZoneInfo("Asia/Manila")
_ASCII_USERNAME = re.compile(r"^[A-Za-z][A-Za-z0-9]{5,19}$")
_NAME_FIELDS = {
    "first_name": "First Name", "family_name": "Last Name",
}
# Full question bank from handout section 5. Numbers, not answer content,
# are persisted for display; secret answers must be stored as Argon2id hashes.
AUTH_QUESTIONS = {
    1: "What was the name of your first pet?",
    2: "Who was your best friend in elementary school?",
    3: "Who was your favorite teacher in high school?",
    4: "What is your mother's maiden first name?",
    5: "What street did you live on in Grade 1?",
    6: "What was the first song you learned by heart?",
    7: "What was the name of your elementary school?",
    8: "What dish did you cook for the first time?",
}


def _only_letters_and_spaces(value: str) -> bool:
    return bool(value) and all(char.isalpha() or char == " " for char in value)


def _check_name(value: str, label: str) -> str:
    if not (2 <= len(value) <= 50):
        raise ValueError(f"{label} must contain 2–50 characters.")
    if any(char.isdecimal() for char in value):
        raise ValueError(f"Numbers are not allowed in {label}.")
    if not _only_letters_and_spaces(value):
        raise ValueError(f"Special characters are not allowed in {label}.")
    if "  " in value or value.startswith(" ") or value.endswith(" "):
        raise ValueError(f"Double or surrounding spaces are not allowed in {label}.")
    if value.isupper():
        raise ValueError("Do not use all capital letters.")
    if re.search(r"(.)\1\1", value, flags=re.IGNORECASE):
        raise ValueError("Three consecutive identical letters are not allowed.")
    if any(word[0] != word[0].upper() for word in value.split(" ")):
        raise ValueError(f"First letter of each word in {label} must be capital.")
    if any(word[1:] != word[1:].lower() for word in value.split(" ")):
        raise ValueError(f"Only the first letter of each word in {label} may be capital.")
    return value


def password_strength(password: str) -> str:
    """Our documented Weak / Medium / Strong policy (handout section 4.9)."""
    if not (8 <= len(password) <= 64):
        return "Weak"
    categories = sum((any(c.islower() for c in password),
                      any(c.isupper() for c in password),
                      any(c.isdigit() for c in password),
                      any(not c.isalnum() for c in password)))
    if len(password) >= 12 and categories >= 3:
        return "Strong"
    if categories >= 3 or (len(password) >= 12 and categories >= 2):
        return "Medium"
    return "Weak"


class SelectedQuestion(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)

    question_number: int = Field(description="Choose one question: " + "; ".join(f"{number}: {question}" for number, question in AUTH_QUESTIONS.items()))
    answer: str = Field(repr=False, description="2–50 letters and single spaces only; no surrounding spaces.")

    @field_validator("question_number")
    @classmethod
    def question_in_bank(cls, value: int) -> int:
        if value not in AUTH_QUESTIONS:
            raise ValueError("Select a valid authentication question (Q1–Q8).")
        return value

    @field_validator("answer")
    @classmethod
    def answer_valid(cls, value: str) -> str:
        if not (2 <= len(value) <= 50):
            raise ValueError("Security answer must contain 2–50 characters.")
        if not _only_letters_and_spaces(value) or "  " in value or value.strip() != value:
            raise ValueError("Security answer must contain letters and single spaces only.")
        return value


class RegistrationCore(BaseModel):
    """Working proposal. The instructor must still accept this reduced field list."""

    model_config = ConfigDict(hide_input_in_errors=True, extra="forbid")

    first_name: str = Field(description="2–50 letters and single spaces; capitalize only the first letter of each word; no all-caps name, surrounding spaces or three consecutive identical letters.")
    family_name: str = Field(description="Last name; same validation as first_name.")
    middle_initial: str | None = Field(default=None, description="Optional single alphabetic middle initial, stored uppercase.")
    birthdate: date = Field(description="YYYY-MM-DD; age must be at least 18 in Asia/Manila. Do not submit age separately.")
    email: EmailStr = Field(description="Valid email, at most 100 characters after normalization; lowercased by backend.")
    username: str = Field(description="6–20 ASCII letters/digits, starting with a letter; lowercased by backend.")
    password: str = Field(repr=False, description="8–64 characters; must be Medium or Strong: at least three of lowercase, uppercase, digits and special characters, or at least 12 characters and two categories.")
    password_confirmation: str = Field(repr=False, description="Must exactly match password.")
    security_questions: Annotated[list[SelectedQuestion], Field(min_length=3, max_length=3, description="Select exactly three distinct question numbers from the bank.")]
    privacy_consent: bool = Field(description="Must be true.")

    @field_validator("first_name", "family_name")
    @classmethod
    def name_format(cls, value: str, info) -> str:
        return _check_name(value, _NAME_FIELDS[info.field_name])

    @field_validator("middle_initial")
    @classmethod
    def initial_format(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if len(value) != 1 or not value.isalpha() or len(value.upper()) != 1:
            raise ValueError("Middle initial must be one letter.")
        return value.upper()

    @field_validator("birthdate")
    @classmethod
    def adult_only(cls, value: date) -> date:
        today = datetime.now(_PHT).date()
        if value > today:
            raise ValueError("Birthdate cannot be in the future.")
        age = today.year - value.year - ((today.month, today.day) < (value.month, value.day))
        if age < 18:
            raise ValueError("You must be at least 18 years old to register.")
        return value

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        result = str(value).lower()
        if len(result) > 100 or " " in result:
            raise ValueError("Email must be valid, contain no spaces and be at most 100 characters.")
        return result

    @field_validator("username")
    @classmethod
    def username_format(cls, value: str) -> str:
        if not _ASCII_USERNAME.fullmatch(value):
            raise ValueError("Username must be 6–20 letters/digits and start with a letter.")
        return value.lower()

    @field_validator("password")
    @classmethod
    def strong_enough(cls, value: str) -> str:
        if not (8 <= len(value) <= 64):
            raise ValueError("Password must contain 8–64 characters.")
        if password_strength(value) == "Weak":
            raise ValueError("Password is too weak. Use a longer and more varied password.")
        return value

    @model_validator(mode="after")
    def check_confirmation_and_questions_and_privacy(self):
        if self.password != self.password_confirmation:
            raise ValueError("Passwords do not match.")
        if len({q.question_number for q in self.security_questions}) != 3:
            raise ValueError("Select three different authentication questions.")
        if self.privacy_consent is not True:
            raise ValueError("You must agree to the Privacy Notice to register.")
        return self
