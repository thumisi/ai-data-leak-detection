"""Authentication helpers for local development; no credentials are hard-coded."""
from datetime import datetime, timedelta, timezone
import os
import secrets

from jose import JWTError, jwt
from passlib.context import CryptContext

SECRET_KEY = os.getenv("DLP_SECRET_KEY") or secrets.token_urlsafe(48)
if len(SECRET_KEY) < 32:
    raise RuntimeError("DLP_SECRET_KEY must be at least 32 characters.")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
MAX_DATABASE_ID = 2**63 - 1
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str | None) -> bool:
    if hashed_password is None:
        pwd_context.dummy_verify()
        return False
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except (ValueError, TypeError):
        return False


def create_access_token(data: dict) -> str:
    payload = data.copy()
    payload["exp"] = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"require_exp": True, "require_sub": True})
        subject = payload.get("sub")
        if not (isinstance(subject, str) and subject.isascii() and subject.isdecimal()
                and len(subject) <= 19 and 0 < int(subject) <= MAX_DATABASE_ID):
            raise ValueError("Invalid subject")
        return payload
    except (JWTError, ValueError, TypeError) as exc:
        raise ValueError("Invalid or expired access token") from exc
