"""Password hashing, secure tokens, and constant-time comparison."""

import hashlib
import hmac
import secrets


def generate_token(length=32):
    """Generate a URL-safe token from length random bytes."""
    if not isinstance(length, int) or isinstance(length, bool):
        raise TypeError("length must be an integer")
    if not 16 <= length <= 256:
        raise ValueError("length must be between 16 and 256")
    return secrets.token_urlsafe(length)


def hash_password(password):
    """Hash a password with scrypt. Store the returned string."""
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")

    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt$16384$8$1${salt.hex()}${derived.hex()}"


def verify_password(password, stored_hash):
    """Return True if password matches a KANJO scrypt hash."""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False
    try:
        algorithm, n, r, p, salt_hex, hash_hex = stored_hash.split("$")
        if algorithm != "scrypt" or (n, r, p) != ("16384", "8", "1"):
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        if len(salt) != 16 or len(expected) != 32:
            return False
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=2**14,
            r=8,
            p=1,
            dklen=32,
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def secure_compare(first, second):
    """Compare two strings or byte strings without content-dependent timing."""
    if isinstance(first, str):
        first = first.encode("utf-8")
    if isinstance(second, str):
        second = second.encode("utf-8")
    if not isinstance(first, bytes) or not isinstance(second, bytes):
        raise TypeError("values must be str or bytes")
    return hmac.compare_digest(first, second)
