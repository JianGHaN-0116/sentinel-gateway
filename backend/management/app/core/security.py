"""
Sentinel Gateway — Security Utilities
JWT token management, password hashing, encryption/decryption for secrets.
"""
from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any, Optional

from cryptography.fernet import Fernet
from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.settings import Settings, get_settings

_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# ─── Password hashing ──────────────────────────────────────────────────

def hash_password(password: str) -> str:
    settings = get_settings()
    # bcrypt has a 72-byte limit; truncate if necessary
    pwd_bytes = password.encode("utf-8")
    if len(pwd_bytes) > 72:
        pwd_bytes = pwd_bytes[:72]
    return _pwd_context.hash(pwd_bytes.decode("utf-8", errors="replace"))


def verify_password(plain_password: str, hashed_password: str) -> bool:
    # bcrypt 72-byte limit
    pwd_bytes = plain_password.encode("utf-8")
    if len(pwd_bytes) > 72:
        pwd_bytes = pwd_bytes[:72]
    return _pwd_context.verify(pwd_bytes.decode("utf-8", errors="replace"), hashed_password)


# ─── JWT Token management ──────────────────────────────────────────────

def _get_secret_key() -> str:
    return get_settings().security.secret_key


def create_access_token(
    subject: str,
    extra_claims: Optional[dict[str, Any]] = None,
    expires_delta: Optional[timedelta] = None,
) -> str:
    settings = get_settings()
    if expires_delta is None:
        expires_delta = timedelta(minutes=settings.security.access_token_expire_minutes)
    now = datetime.now(UTC)
    claims: dict[str, Any] = {
        "sub": subject,
        "iat": now,
        "exp": now + expires_delta,
        "type": "access",
    }
    if extra_claims:
        claims.update(extra_claims)
    return jwt.encode(claims, _get_secret_key(), algorithm="HS512")


def create_refresh_token(
    subject: str,
    extra_claims: Optional[dict[str, Any]] = None,
) -> str:
    settings = get_settings()
    expires_delta = timedelta(days=settings.security.refresh_token_expire_days)
    now = datetime.now(UTC)
    claims: dict[str, Any] = {
        "sub": subject,
        "iat": now,
        "exp": now + expires_delta,
        "type": "refresh",
    }
    if extra_claims:
        claims.update(extra_claims)
    return jwt.encode(claims, _get_secret_key(), algorithm="HS512")


def decode_token(token: str) -> Optional[dict[str, Any]]:
    try:
        return jwt.decode(token, _get_secret_key(), algorithms=["HS512"])
    except JWTError:
        return None


# ─── Encryption for API keys and secrets ───────────────────────────────

def _get_fernet() -> Fernet:
    settings = get_settings()
    key = settings.security.encryption_key.encode()
    # Fernet requires a 32-byte url-safe base64-encoded key
    derived = hashlib.sha256(key).digest()
    import base64
    fernet_key = base64.urlsafe_b64encode(derived)
    return Fernet(fernet_key)


def encrypt_secret(plaintext: str) -> str:
    f = _get_fernet()
    return f.encrypt(plaintext.encode()).decode()


def decrypt_secret(ciphertext: str) -> str:
    f = _get_fernet()
    return f.decrypt(ciphertext.encode()).decode()


def hash_fingerprint(value: str) -> str:
    """Create a SHA-256 fingerprint for key identification."""
    return hashlib.sha256(value.encode()).hexdigest()[:16]
