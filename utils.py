"""Small encoding and secure-random utility functions."""

import base64
import secrets


def random_bytes(length=32):
    if not isinstance(length, int) or isinstance(length, bool):
        raise TypeError("length must be an integer")
    if not 1 <= length <= 4096:
        raise ValueError("length must be between 1 and 4096")
    return secrets.token_bytes(length)


def encode_base64(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes or str")
    return base64.b64encode(data).decode("ascii")


def decode_base64(data):
    if not isinstance(data, str):
        raise TypeError("data must be a string")
    return base64.b64decode(data, validate=True)
