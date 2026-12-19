"""Authenticated encryption helpers based on AES-256-GCM."""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

_KEY_SIZE = 32
_NONCE_SIZE = 12
_SALT_SIZE = 16
_KEY_PREFIX = b"KJA1"
_PASSWORD_PREFIX = b"KJP1"
_ITERATIONS = 600_000


def generate_key():
    """Return a new random 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt(data, key):
    """Encrypt bytes and return a versioned binary token."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not isinstance(key, bytes) or len(key) != _KEY_SIZE:
        raise ValueError("key must be exactly 32 bytes")

    nonce = os.urandom(_NONCE_SIZE)
    encrypted = AESGCM(key).encrypt(nonce, data, _KEY_PREFIX)
    return _KEY_PREFIX + nonce + encrypted


def decrypt(token, key):
    """Decrypt a token produced by encrypt()."""
    if not isinstance(token, bytes):
        raise TypeError("token must be bytes")
    if not isinstance(key, bytes) or len(key) != _KEY_SIZE:
        raise ValueError("key must be exactly 32 bytes")
    if not token.startswith(_KEY_PREFIX) or len(token) < 4 + _NONCE_SIZE + 16:
        raise ValueError("Invalid or incomplete encrypted data")

    nonce = token[4:16]
    encrypted = token[16:]
    return AESGCM(key).decrypt(nonce, encrypted, _KEY_PREFIX)


def _derive_key(password, salt):
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    if not isinstance(salt, bytes) or len(salt) != _SALT_SIZE:
        raise ValueError("Invalid salt")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=_KEY_SIZE,
        salt=salt,
        iterations=_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_with_password(data, password):
    """Encrypt bytes using a password-derived AES-256 key."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")

    salt = os.urandom(_SALT_SIZE)
    nonce = os.urandom(_NONCE_SIZE)
    key = _derive_key(password, salt)
    encrypted = AESGCM(key).encrypt(nonce, data, _PASSWORD_PREFIX)
    return _PASSWORD_PREFIX + salt + nonce + encrypted


def decrypt_with_password(token, password):
    """Decrypt a token produced by encrypt_with_password()."""
    if not isinstance(token, bytes):
        raise TypeError("token must be bytes")
    if not token.startswith(_PASSWORD_PREFIX):
        raise ValueError("Invalid encrypted data format")
    if len(token) < 4 + _SALT_SIZE + _NONCE_SIZE + 16:
        raise ValueError("Encrypted data is incomplete")

    salt = token[4:20]
    nonce = token[20:32]
    encrypted = token[32:]
    key = _derive_key(password, salt)
    return AESGCM(key).decrypt(nonce, encrypted, _PASSWORD_PREFIX)
