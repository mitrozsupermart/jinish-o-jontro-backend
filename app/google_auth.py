"""
Google sign-in for customers, wired to this backend (MongoDB + app.auth_utils).

  POST /api/auth/customer/google/token   {"id_token": "<Google ID token from the Android app>"}
  -> {"token": "<customer JWT>", "customer": {"id", "email", "name"}}  (same as email OTP verify)

A Google user with the same email as an existing OTP account signs into that same account.

Needs in requirements.txt:   google-auth>=2.30
Needs on Render (Environment):
  GOOGLE_WEB_CLIENT_ID = 200319205599-635v8u0jp2a9dpbeo6mulubp52kfpkv5.apps.googleusercontent.com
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

# The Android app asks Google for a token addressed to the WEB client ID, so that is the audience.
GOOGLE_WEB_CLIENT_ID = os.environ.get("GOOGLE_WEB_CLIENT_ID", "")

_google_request = google_requests.Request()


class GoogleTokenRequest(BaseModel):
    id_token: str = Field(min_length=20, max_length=4096)


def _verify(token: str) -> dict:
    return google_id_token.verify_oauth2_token(token, _google_request, GOOGLE_WEB_CLIENT_ID)


@router.post("/api/auth/customer/google/token")
async def customer_google_token(body: GoogleTokenRequest):
    if not GOOGLE_WEB_CLIENT_ID:
        raise HTTPException(status_code=503, detail="Google sign-in is not configured on the server")

    try:
        claims = await run_in_threadpool(_verify, body.id_token)
    except ValueError:
        raise HTTPException(status_code=401, detail="Google sign-in failed. Please try again.")

    email = (claims.get("email") or "").strip().lower()
    if not email or not claims.get("email_verified"):
        raise HTTPException(status_code=401, detail="Your Google account has no verified email.")

    db = get_db()
    customer = await db.customers.find_one({"email": email})
    if not customer:
        name = (claims.get("name") or claims.get("given_name") or "").strip()[:100]
        if len(name) < 2:
            name = email.split("@")[0][:100]
        customer = {
            "id": str(uuid4()),
            "email": email,
            "name": name,
            "auth_provider": "google",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        await db.customers.insert_one(customer)

    token = create_access_token({"sub": customer["id"], "scope": "customer", "email": customer["email"]})
    return {
        "token": token,
        "customer": {"id": customer["id"], "email": customer["email"], "name": customer["name"], "phone": customer.get("phone", "")},
    }
