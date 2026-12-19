# KANJO

**KANJO — Python Security & Cryptography Toolkit**

Version: `1.0.0`

KANJO is a cross-platform Python package for authenticated encryption,
hashing, message authentication, password hashing, and secure token generation.

## Features

- AES-256-GCM authenticated encryption
- Password-based encryption using PBKDF2-HMAC-SHA256
- SHA-256 and SHA-512
- HMAC-SHA256 generation and verification
- Scrypt password hashing
- Secure random tokens and bytes
- Base64 encoding and decoding
- Windows, Linux, and Android/Pydroid (subject to cryptography wheel availability)

## Install

```bash
python -m pip install -r requirements.txt
python -m pip install .
```

## Quick start

```python
import kanjo

key = kanjo.generate_key()
message = b"Hello KANJO"

encrypted = kanjo.encrypt(message, key)
decrypted = kanjo.decrypt(encrypted, key)

print(decrypted.decode("utf-8"))
```

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Security notes

- Keep encryption keys secret and store them separately from ciphertext.
- Losing an encryption key means the encrypted data cannot be recovered.
- Never reuse an AES-GCM nonce with the same key. KANJO generates a fresh nonce
  for every encryption operation.
- Password-based encryption uses a random salt; identical passwords do not
  produce identical ciphertext.
- This project is a starter toolkit, not a substitute for an independent
  security audit. Review threat models and deployment requirements before
  using it for sensitive production data.

## License

MIT
