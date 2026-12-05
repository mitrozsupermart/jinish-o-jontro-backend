"""
Google sign-in for customers, for the Jinish O Jontro FastAPI backend on Render.

Adds: POST /api/auth/customer/google/token
Body:  {"id_token": "<Google ID token from the Android app>"}
Reply: the same shape as /api/auth/customer/email/otp/verify:
       {"token": "<your customer JWT>", "customer": {"id": "...", "email": "...", "name": "..."}}
"""

import os
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, HTTPException
from fastapi.concurrency import run_in_threadpool
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token
from pydantic import BaseModel, Field

from app.auth_utils import create_access_token
from app.db import get_db

router = APIRouter()

# The Android app asks Google for a token addressed to the WEB client ID (not the Android one),
# so that is the audience to check here.
GOOGLE_WEB_CLIENT_ID = os.environ.get("GOOGLE_WEB_CLIENT_ID", "")

_google_request = google_requests.Request()


class GoogleTokenRequest(BaseModel):
    id_token: str = Field(min_length=20, max_length=4096)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


async def find_or_create_customer(email: str, name: str) -> dict:
    """Return the customer with this email, creating it if new."""
    db = get_db()
    clean_email = email.lower().strip()
    clean_name = (name or "").strip() or clean_email.split("@")[0]

    customer = await db.customers.find_one({"email": clean_email})
    if not customer:
        customer = {
            "id": str(uuid4()),
            "email": clean_email,
            "name": clean_name,
            "created_at": _now_iso(),
        }
        await db.customers.insert_one(customer)
    elif clean_name and not customer.get("name"):
        await db.customers.update_one({"id": customer["id"]}, {"$set": {"name": clean_name}})
        customer["name"] = clean_name

    return customer


async def issue_customer_token(customer: dict) -> str:
    """Return the customer JWT, matching /api/auth/customer/email/otp/verify."""
    return create_access_token(
        {
            "sub": customer["id"],
            "scope": "customer",
            "email": customer["email"],
        }
    )


def _verify(token: str) -> dict:
    return google_id_token.verify_oauth2_token(token, _google_request, GOOGLE_WEB_CLIENT_ID)


@router.post("/api/auth/customer/google/token")
async def customer_google_token(body: GoogleTokenRequest):
    if not GOOGLE_WEB_CLIENT_ID:
        raise HTTPException(status_code=503, detail="Google sign-in is not configured on the server")

    try:
        # Checks the signature, expiry, issuer (accounts.google.com) and audience.
        claims = await run_in_threadpool(_verify, body.id_token)
    except ValueError:
        raise HTTPException(status_code=401, detail="Google sign-in failed. Please try again.")

    email = (claims.get("email") or "").strip().lower()
    if not email or not claims.get("email_verified"):
        raise HTTPException(status_code=401, detail="Your Google account has no verified email.")

    name = (claims.get("name") or claims.get("given_name") or "").strip()[:100]

    customer = await find_or_create_customer(email, name)
    token = await issue_customer_token(customer)

    return {
        "token": token,
        "customer": {
            "id": str(customer["id"]),
            "email": customer.get("email", email),
            "name": customer.get("name") or name,
        },
    }
