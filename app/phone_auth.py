"""
Phone + password sign-in for customers, wired to this backend (MongoDB + app.auth_utils).

Routes
  POST /api/auth/customer/phone/register       {"name", "phone", "password", "device_id"}
       -> {"token", "customer": {"id","email","name","phone"}}      409 number taken, 403 device limit
  POST /api/auth/customer/phone/login          {"phone", "password", "device_id"}
       -> {"token", "customer": {...}}                               401 one generic message
  POST /api/auth/customer/phone/forgot-request {"phone"}
       -> always {"ok": true}  (flags the account when the number exists; never says whether it does)
  POST /api/auth/customer/save-phone           customer   {"phone"}  -> {"id","email","name","phone"}
  GET  /api/auth/customer/me                   customer   -> {"id","email","name","phone"}
  POST /api/admin/app-customers/{id}/reset-password   admin  -> {"temp_password": "..."}

Security
- Passwords: PBKDF2-HMAC-SHA256, 120,000 iterations, random 16-byte salt, constant-time compare.
- Brute-force limits kept in MongoDB (collection auth_rate_limits, TTL index on expires_at):
      login     5 failed tries per phone and per IP every 15 minutes
      register  3 per IP per hour
      forgot    2 per phone per hour (and 10 per IP per hour)
- At most MAX_ACCOUNTS_PER_DEVICE phone accounts created from one device (silent until hit).

main.py needs (see MAIN_PY_EDITS.txt, NEW EDIT G): import the router and include it FIRST.
"""

import base64
import hashlib
import hmac
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from app.auth_utils import create_access_token, require_admin, require_customer
from app.db import get_db

# ---- Settings -----------------------------------------------------------------------------
MAX_ACCOUNTS_PER_DEVICE = 2

PBKDF2_ITERATIONS = 120_000
LOGIN_LIMIT, LOGIN_WINDOW = 5, timedelta(minutes=15)
REGISTER_LIMIT, REGISTER_WINDOW = 3, timedelta(hours=1)
FORGOT_PHONE_LIMIT, FORGOT_IP_LIMIT, FORGOT_WINDOW = 2, 10, timedelta(hours=1)
# --------------------------------------------------------------------------------------------

log = logging.getLogger("phone_auth")
router = APIRouter()

PHONE_RE = re.compile(r"^[6-9]\d{9}$")
GENERIC_LOGIN_ERROR = "Mobile number or password is incorrect"
TOO_MANY = "Too many attempts. Please try again in a few minutes."

_indexes_ready = False


async def _ensure_indexes(db) -> None:
    global _indexes_ready
    if _indexes_ready:
        return
    try:
        await db.auth_rate_limits.create_index("expires_at", expireAfterSeconds=0)
        await db.auth_rate_limits.create_index("key")
        await db.customers.create_index("registered_device_id", sparse=True)
        await db.customers.create_index(
            "phone",
            unique=True,
            name="phone_unique_nonempty",
            partialFilterExpression={"phone": {"$type": "string", "$gt": ""}},
        )
    except Exception as e:  # an old duplicate phone must not take sign-in down
        log.warning("phone_auth index setup: %s", e)
    _indexes_ready = True


# ---- Password hashing ---------------------------------------------------------------------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ITERATIONS, base64.b64encode(salt).decode(), base64.b64encode(dk).decode()
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt_b64, hash_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


# A fixed hash so an unknown number costs the same time as a wrong password.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


# ---- Rate limits --------------------------------------------------------------------------
def _now() -> datetime:
    return datetime.now(timezone.utc)


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


async def _count(db, key: str) -> int:
    doc = await db.auth_rate_limits.find_one({"key": key, "expires_at": {"$gt": _now()}})
    return int(doc["count"]) if doc else 0


async def _hit(db, key: str, window: timedelta) -> int:
    now = _now()
    await db.auth_rate_limits.delete_many({"key": key, "expires_at": {"$lte": now}})
    doc = await db.auth_rate_limits.find_one_and_update(
        {"key": key},
        {"$inc": {"count": 1}, "$setOnInsert": {"expires_at": now + window}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return int(doc["count"])


async def _clear(db, key: str) -> None:
    await db.auth_rate_limits.delete_many({"key": key})


# ---- Helpers ------------------------------------------------------------------------------
def _clean_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw or "")[-10:]
    if not PHONE_RE.match(digits):
        raise HTTPException(status_code=400, detail="Please enter a valid 10-digit mobile number")
    return digits


def _public(c: dict) -> dict:
    return {
        "id": c["id"],
        "email": c.get("email") or "",
        "name": c.get("name") or "",
        "phone": c.get("phone") or "",
    }


def _auth_response(c: dict) -> dict:
    token = create_access_token(
        {"sub": c["id"], "scope": "customer", "email": c.get("email") or "", "phone": c.get("phone") or ""}
    )
    return {"token": token, "customer": _public(c)}


def _customer_id(principal) -> str:
    if isinstance(principal, dict):
        return principal.get("id") or principal.get("sub") or ""
    return getattr(principal, "id", "") or ""


# ---- Models -------------------------------------------------------------------------------
class RegisterBody(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    phone: str = Field(min_length=10, max_length=20)
    password: str = Field(min_length=6, max_length=128)
    device_id: str = Field(default="", max_length=64)


class LoginBody(BaseModel):
    phone: str = Field(min_length=10, max_length=20)
    password: str = Field(min_length=1, max_length=128)
    device_id: str = Field(default="", max_length=64)


class ForgotBody(BaseModel):
    phone: str = Field(min_length=10, max_length=20)


class SavePhoneBody(BaseModel):
    phone: str = Field(min_length=10, max_length=20)


# ---- Routes -------------------------------------------------------------------------------
@router.post("/api/auth/customer/phone/register")
async def phone_register(body: RegisterBody, request: Request):
    db = get_db()
    await _ensure_indexes(db)
    ip = _client_ip(request)
    if await _hit(db, f"register:ip:{ip}", REGISTER_WINDOW) > REGISTER_LIMIT:
        raise HTTPException(status_code=429, detail=TOO_MANY)

    phone = _clean_phone(body.phone)
    name = body.name.strip()
    if len(name) < 2:
        raise HTTPException(status_code=400, detail="Name must be at least 2 characters")

    if await db.customers.find_one({"phone": phone}, {"_id": 1}):
        raise HTTPException(status_code=409, detail="This number is already registered")

    device_id = body.device_id.strip()
    if device_id:
        made = await db.customers.count_documents({"registered_device_id": device_id})
        if made >= MAX_ACCOUNTS_PER_DEVICE:
            raise HTTPException(
                status_code=403,
                detail="New accounts can't be created on this device. Please sign in or contact the store.",
            )

    customer = {
        "id": str(uuid4()),
        "email": "",
        "name": name[:100],
        "phone": phone,
        "password_hash": hash_password(body.password),
        "auth_provider": "phone",
        "registered_device_id": device_id or None,
        "device_ids": [device_id] if device_id else [],
        "reset_requested": False,
        "created_at": _now().isoformat(),
    }
    try:
        await db.customers.insert_one(customer)
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="This number is already registered")
    return _auth_response(customer)


@router.post("/api/auth/customer/phone/login")
async def phone_login(body: LoginBody, request: Request):
    db = get_db()
    await _ensure_indexes(db)
    ip = _client_ip(request)
    phone = re.sub(r"\D", "", body.phone or "")[-10:]
    phone_key, ip_key = f"login:phone:{phone}", f"login:ip:{ip}"

    if await _count(db, phone_key) >= LOGIN_LIMIT or await _count(db, ip_key) >= LOGIN_LIMIT:
        raise HTTPException(status_code=429, detail=TOO_MANY)

    customer = await db.customers.find_one({"phone": phone}) if PHONE_RE.match(phone) else None
    stored = (customer or {}).get("password_hash") or _DUMMY_HASH
    ok = verify_password(body.password, stored) and customer is not None and bool(customer.get("password_hash"))

    if not ok:
        await _hit(db, phone_key, LOGIN_WINDOW)
        await _hit(db, ip_key, LOGIN_WINDOW)
        raise HTTPException(status_code=401, detail=GENERIC_LOGIN_ERROR)

    await _clear(db, phone_key)
    device_id = body.device_id.strip()
    update = {"$set": {"last_login_at": _now().isoformat()}}
    if device_id:
        update["$addToSet"] = {"device_ids": device_id}
    await db.customers.update_one({"id": customer["id"]}, update)
    return _auth_response(customer)


@router.post("/api/auth/customer/phone/forgot-request")
async def phone_forgot(body: ForgotBody, request: Request):
    db = get_db()
    await _ensure_indexes(db)
    ip = _client_ip(request)
    phone = re.sub(r"\D", "", body.phone or "")[-10:]
    if not PHONE_RE.match(phone):
        raise HTTPException(status_code=400, detail="Please enter a valid 10-digit mobile number")

    if (
        await _hit(db, f"forgot:phone:{phone}", FORGOT_WINDOW) > FORGOT_PHONE_LIMIT
        or await _hit(db, f"forgot:ip:{ip}", FORGOT_WINDOW) > FORGOT_IP_LIMIT
    ):
        raise HTTPException(status_code=429, detail=TOO_MANY)

    await db.customers.update_one(
        {"phone": phone},
        {"$set": {"reset_requested": True, "reset_requested_at": _now().isoformat()}},
    )
    # Same answer whether or not the number exists.
    return {"ok": True}


@router.post("/api/auth/customer/save-phone")
async def save_phone(body: SavePhoneBody, principal=Depends(require_customer)):
    db = get_db()
    await _ensure_indexes(db)
    cid = _customer_id(principal)
    phone = _clean_phone(body.phone)
    other = await db.customers.find_one({"phone": phone, "id": {"$ne": cid}}, {"_id": 1})
    if other:
        raise HTTPException(status_code=409, detail="This number is already used by another account")
    try:
        customer = await db.customers.find_one_and_update(
            {"id": cid},
            {"$set": {"phone": phone}},
            return_document=ReturnDocument.AFTER,
        )
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="This number is already used by another account")
    if not customer:
        raise HTTPException(status_code=404, detail="Account not found")
    return _public(customer)


@router.get("/api/auth/customer/me")
async def customer_me(principal=Depends(require_customer)):
    db = get_db()
    customer = await db.customers.find_one({"id": _customer_id(principal)})
    if not customer:
        raise HTTPException(status_code=404, detail="Account not found")
    return _public(customer)


_TEMP_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o/1/l/i to avoid mix-ups on WhatsApp


@router.post("/api/admin/app-customers/{customer_id}/reset-password")
async def admin_reset_password(customer_id: str, admin: dict = Depends(require_admin)):
    db = get_db()
    customer = await db.customers.find_one({"id": customer_id}, {"_id": 0, "id": 1, "phone": 1})
    if not customer:
        raise HTTPException(status_code=404, detail="Customer not found")
    if not customer.get("phone"):
        raise HTTPException(status_code=400, detail="This customer has no mobile number to sign in with")
    temp = "".join(secrets.choice(_TEMP_ALPHABET) for _ in range(8))
    await db.customers.update_one(
        {"id": customer_id},
        {
            "$set": {
                "password_hash": hash_password(temp),
                "reset_requested": False,
                "password_reset_at": _now().isoformat(),
            }
        },
    )
    await _clear(db, f"login:phone:{customer['phone']}")
    return {"temp_password": temp}
