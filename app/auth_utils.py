from datetime import datetime, timedelta, timezone
from typing import Iterable
import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from app.config import settings_env

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    if not password_hash:
        return False
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(payload: dict) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings_env.jwt_expire_minutes)
    to_encode = {**payload, "exp": expire}
    return jwt.encode(to_encode, settings_env.jwt_secret, algorithm=settings_env.jwt_algorithm)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, settings_env.jwt_secret, algorithms=[settings_env.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token") from exc


def _extract_claims(credentials: HTTPAuthorizationCredentials | None) -> dict | None:
    if not credentials or not credentials.credentials:
        return None
    return decode_token(credentials.credentials)


async def get_optional_customer(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> dict | None:
    claims = _extract_claims(credentials)
    if not claims or claims.get("scope") != "customer":
        return None
    return claims


async def require_customer(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> dict:
    claims = _extract_claims(credentials)
    if not claims or claims.get("scope") != "customer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Customer login required")
    return claims


async def require_admin(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> dict:
    claims = _extract_claims(credentials)
    if not claims or claims.get("scope") != "admin":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Staff login required")
    return claims


def require_role(allowed_roles: Iterable[str]):
    allowed = set(allowed_roles)

    async def _checker(claims: dict = Depends(require_admin)) -> dict:
        if claims.get("role") not in allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return claims

    return _checker
