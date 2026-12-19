"""Hashing and message-authentication helpers."""

import hashlib
import hmac


def _as_bytes(data):
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, bytes):
        return data
    raise TypeError("data must be str or bytes")


def sha256(data):
    return hashlib.sha256(_as_bytes(data)).hexdigest()


def sha512(data):
    return hashlib.sha512(_as_bytes(data)).hexdigest()


def file_hash(path, algorithm="sha256"):
    algorithms = {"sha256": hashlib.sha256, "sha512": hashlib.sha512}
    if algorithm not in algorithms:
        raise ValueError("Unsupported hash algorithm")

    digest = algorithms[algorithm]()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_hmac(data, key):
    data = _as_bytes(data)
    if not isinstance(key, bytes) or not key:
        raise TypeError("key must be non-empty bytes")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def verify_hmac(data, key, signature):
    if not isinstance(signature, str):
        return False
    try:
        expected = create_hmac(data, key)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, signature)
