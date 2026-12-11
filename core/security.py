"""Password hashing, API keys and signed tokens.

No JWT library is needed: a token is ``username.expiry.signature`` where the
signature is HMAC-SHA256 over the first two parts with the app secret.
Passwords are hashed with PBKDF2-HMAC-SHA256 from the standard library.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import time

PBKDF2_ITERATIONS = 260_000


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            (password or "").encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iterations),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate.hex(), digest_hex)


def generate_api_key() -> tuple[str, str]:
    """Return ``(raw_key, stored_hash)``. Only the hash is stored."""
    raw = "vk_" + secrets.token_urlsafe(32)
    return raw, hashlib.sha256(raw.encode("utf-8")).hexdigest()


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256((raw_key or "").encode("utf-8")).hexdigest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


class TokenSigner:
    def __init__(self, secret: str, *, ttl_seconds: int = 12 * 3600) -> None:
        self._secret = (secret or "dev-secret-change-me").encode("utf-8")
        self._ttl = ttl_seconds

    def issue(self, username: str) -> str:
        expiry = int(time.time()) + self._ttl
        payload = f"{username}.{expiry}"
        signature = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).digest()
        return f"{_b64(payload.encode('utf-8'))}.{_b64(signature)}"

    def verify(self, token: str) -> str | None:
        try:
            payload_b64, signature_b64 = (token or "").split(".", 1)
            payload = _unb64(payload_b64).decode("utf-8")
            username, expiry_text = payload.rsplit(".", 1)
            if int(expiry_text) < int(time.time()):
                return None
            expected = hmac.new(
                self._secret, payload.encode("utf-8"), hashlib.sha256
            ).digest()
            if not hmac.compare_digest(expected, _unb64(signature_b64)):
                return None
            return username
        except Exception:  # noqa: BLE001 - any malformed token is rejected
            return None
