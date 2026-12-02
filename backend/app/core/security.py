"""JWT-style HMAC-SHA256 authentication, PBKDF2 password hashing, RBAC, and audit logging."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, HTTPException, Header
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import AuditLog, UserAccount, get_db


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def hash_password(password: str, salt: str | None = None) -> str:
    actual_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), actual_salt.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${actual_salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt, expected_hex = stored.split("$", 2)
    except ValueError:
        return False
    if scheme != "pbkdf2_sha256":
        return False
    candidate = hash_password(password, salt=salt)
    return hmac.compare_digest(candidate, stored)


def create_access_token(username: str, role: str, full_name: str) -> str:
    now = int(time.time())
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url_encode(
        json.dumps(
            {
                "sub": username,
                "role": role,
                "name": full_name,
                "iat": now,
                "exp": now + settings.token_ttl_seconds,
            },
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(settings.ensure_secret().encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Invalid bearer token format")
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(settings.ensure_secret().encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Malformed bearer token") from exc

    if not hmac.compare_digest(expected_sig, actual_sig):
        raise HTTPException(status_code=401, detail="Token signature verification failed")
    if int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=401, detail="Token expired")
    return payload


@dataclass
class AuthenticatedUser:
    username: str
    role: str
    full_name: str


def seed_default_users(db: Session) -> None:
    defaults = [
        ("admin", "SentinelAdmin!2026", "admin", "Lead SOC Administrator"),
        ("analyst", "SentinelAnalyst!2026", "analyst", "Tier-2 SOC Analyst"),
    ]
    created = False
    for username, raw_pw, role, full_name in defaults:
        if not db.query(UserAccount).filter(UserAccount.username == username).first():
            db.add(
                UserAccount(
                    username=username,
                    password_hash=hash_password(raw_pw),
                    role=role,
                    full_name=full_name,
                )
            )
            created = True
    if created:
        db.commit()


def get_optional_user(authorization: str | None = Header(default=None)) -> AuthenticatedUser | None:
    if not authorization:
        return None
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Authorization header must use Bearer scheme")
    token = authorization.split(" ", 1)[1].strip()
    claims = decode_access_token(token)
    return AuthenticatedUser(
        username=str(claims["sub"]),
        role=str(claims.get("role", "analyst")),
        full_name=str(claims.get("name", claims["sub"])),
    )


def require_authenticated(user: AuthenticatedUser | None = Depends(get_optional_user)) -> AuthenticatedUser:
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required — sign in via SOC Operator menu")
    return user


def require_admin(user: AuthenticatedUser = Depends(require_authenticated)) -> AuthenticatedUser:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required for this operation")
    return user


def record_audit(
    db: Session,
    actor: str,
    role: str,
    action: str,
    target: str,
    details: str = "",
) -> None:
    db.add(
        AuditLog(
            actor=actor,
            role=role,
            action=action,
            target=target,
            details=details,
        )
    )
    db.commit()
