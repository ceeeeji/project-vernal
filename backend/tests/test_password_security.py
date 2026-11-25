from app.password_security import (hash_password, verify_password,
                                  hash_security_answer, verify_security_answer)


def test_argon2id_hash_is_not_plaintext_and_salted():
    a = hash_password("ExampleOnly123!")
    b = hash_password("ExampleOnly123!")
    assert a.startswith("$argon2id$")
    assert a != b
    assert verify_password(a, "ExampleOnly123!")
    assert not verify_password(a, "WrongPassword123!")


def test_bad_hash_fails_closed():
    assert not verify_password("broken-hash", "ExampleOnly123!")


def test_security_answer_case_insensitive():
    stored = hash_security_answer("Bantay")
    assert verify_security_answer(stored, "bantay")
    assert not verify_security_answer(stored, "Wrong")
