"""Password and security-answer hashing for Vernal (Phase 2A).

Never use a fast hash such as bare SHA-256 for account passwords.
"""
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

# OWASP's Argon2id option: 19 MiB, 2 iterations, 1 lane.
# Benchmark and revisit settings for the real deployment environment.
_HASHER = PasswordHasher(time_cost=2, memory_cost=19 * 1024, parallelism=1,
                         hash_len=32, salt_len=16, type=Type.ID)


def hash_password(password: str) -> str:
    return _HASHER.hash(password)


def verify_password(stored_hash: str, attempted_password: str) -> bool:
    try:
        return bool(_HASHER.verify(stored_hash, attempted_password))
    except (VerificationError, InvalidHashError):
        return False


def normalize_security_answer(answer: str) -> str:
    # Section 5 requires case-insensitive matching; spaces are validated upstream.
    return answer.lower()


def hash_security_answer(answer: str) -> str:
    return hash_password(normalize_security_answer(answer))


def verify_security_answer(stored_hash: str, attempted_answer: str) -> bool:
    return verify_password(stored_hash, normalize_security_answer(attempted_answer))
