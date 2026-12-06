"""
Product photo uploads + Bengali auto-fill, wired to this backend (MongoDB + app.auth_utils).

  POST /api/admin/uploads           admin, multipart field "file" -> {"url": "/uploads/<name>"}
  GET  /uploads/{name}              public, serves the image
  POST /api/products/bengali-autofill  admin -> {"updated": <count>}
       fills missing name_bn and description_bn from the English text.

Photos are stored in MongoDB (collection "uploads"), NOT on Render's disk, so they survive
redeploys and restarts. Max 8 MB per image.

Translation uses Google Translate's free public endpoint through the Python standard library
(no key, no extra package). If it fails for a product, that product is skipped and the rest continue.

Needs in requirements.txt:  python-multipart>=0.0.9
"""

import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from uuid import uuid4

from bson.binary import Binary
from fastapi import APIRouter, Depends, HTTPException, Response, UploadFile
from fastapi.concurrency import run_in_threadpool

from app.auth_utils import require_admin
from app.db import get_db

router = APIRouter()

MAX_BYTES = 8 * 1024 * 1024
ALLOWED_EXT = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp", ".gif": "image/gif", ".avif": "image/avif"}
NAME_RE = re.compile(r"^[a-f0-9]{32}\.(jpg|jpeg|png|webp|gif|avif)$")


@router.post("/api/admin/uploads")
async def admin_upload(file: UploadFile, admin: dict = Depends(require_admin)):
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    if len(data) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="Image is larger than 8 MB")
    kind = (file.content_type or "").lower()
    if kind and not kind.startswith("image/"):
        raise HTTPException(status_code=400, detail="Only image files are allowed")

    filename = file.filename or ""
    ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ALLOWED_EXT:
        ext = ".jpg"
    name = f"{uuid4().hex}{ext}"

    await get_db().uploads.insert_one(
        {
            "_id": name,
            "content_type": kind if kind.startswith("image/") else ALLOWED_EXT[ext],
            "size": len(data),
            "data": Binary(data),
            "uploaded_by": admin.get("email", ""),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    return {"url": f"/uploads/{name}"}


@router.get("/uploads/{name}")
async def serve_upload(name: str):
    if not NAME_RE.match(name):
        raise HTTPException(status_code=404, detail="Not found")
    doc = await get_db().uploads.find_one({"_id": name})
    if not doc:
        raise HTTPException(status_code=404, detail="Not found")
    return Response(
        content=bytes(doc["data"]),
        media_type=doc.get("content_type") or "image/jpeg",
        headers={"Cache-Control": "public, max-age=31536000, immutable"},
    )


def _translate_sync(text: str) -> str:
    url = "https://translate.googleapis.com/translate_a/single?" + urllib.parse.urlencode(
        {"client": "gtx", "sl": "en", "tl": "bn", "dt": "t", "q": text}
    )
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return "".join(part[0] for part in (payload[0] or []) if part and part[0]).strip()


async def translate_to_bengali(text: str) -> str:
    return await run_in_threadpool(_translate_sync, text)


@router.post("/api/products/bengali-autofill")
async def bengali_autofill(_admin: dict = Depends(require_admin)):
    db = get_db()
    products = await db.products.find(
        {}, {"_id": 0, "id": 1, "name": 1, "name_bn": 1, "description": 1, "description_bn": 1}
    ).to_list(length=2000)

    updated = 0
    for p in products:
        change: dict = {}
        try:
            if not (p.get("name_bn") or "").strip() and (p.get("name") or "").strip():
                change["name_bn"] = await translate_to_bengali(p["name"].strip())
            if not (p.get("description_bn") or "").strip() and (p.get("description") or "").strip():
                change["description_bn"] = await translate_to_bengali(p["description"].strip()[:4000])
        except Exception as exc:  # network hiccup or rate limit: skip this product
            print(f"bengali-autofill skipped {p.get('id')}: {exc}")
        change = {k: v for k, v in change.items() if v}
        if change:
            await db.products.update_one({"id": p["id"]}, {"$set": change})
            updated += 1
    return {"updated": updated}
