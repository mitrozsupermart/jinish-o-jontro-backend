"""
Customer wishlist, wired to this backend (MongoDB + app.auth_utils).

  GET    /api/wishlist               -> saved products, newest first, same shape as GET /api/products
  PUT    /api/wishlist/{product_id}  -> {"product_id": ..., "wished": true}   (safe to repeat)
  DELETE /api/wishlist/{product_id}  -> {"product_id": ..., "wished": false}  (safe to repeat)

Stored on the customer document as "wishlist": [{"product_id", "added_at"}], so deleting the
account deletes it too. Hidden, private or deleted products are left out, exactly like GET /api/products.
"""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException

from app.auth_utils import require_customer
from app.db import get_db

router = APIRouter()

MAX_WISHLIST_ITEMS = 500
VISIBLE = {"is_active": True, "is_private": {"$ne": True}}


async def _entries(customer_id: str) -> list[dict]:
    doc = await get_db().customers.find_one({"id": customer_id}, {"_id": 0, "wishlist": 1})
    if doc is None:
        raise HTTPException(status_code=404, detail="Customer not found")
    return list(doc.get("wishlist") or [])


@router.get("/api/wishlist")
async def get_wishlist(claims: dict = Depends(require_customer)):
    entries = await _entries(claims["sub"])
    ids = [e.get("product_id") for e in entries if e.get("product_id")]
    if not ids:
        return []
    products = await get_db().products.find({**VISIBLE, "id": {"$in": ids}}, {"_id": 0}).to_list(length=MAX_WISHLIST_ITEMS)
    by_id = {p["id"]: p for p in products}
    newest_first = sorted(entries, key=lambda e: e.get("added_at", ""), reverse=True)
    return [by_id[e["product_id"]] for e in newest_first if e.get("product_id") in by_id]


@router.put("/api/wishlist/{product_id}")
async def add_to_wishlist(product_id: str, claims: dict = Depends(require_customer)):
    db = get_db()
    if not await db.products.find_one({**VISIBLE, "id": product_id}, {"_id": 1}):
        raise HTTPException(status_code=404, detail="Product not found")
    entries = await _entries(claims["sub"])
    if not any(e.get("product_id") == product_id for e in entries):
        if len(entries) >= MAX_WISHLIST_ITEMS:
            raise HTTPException(status_code=400, detail="Your wishlist is full")
        entry = {"product_id": product_id, "added_at": datetime.now(timezone.utc).isoformat()}
        await db.customers.update_one({"id": claims["sub"]}, {"$push": {"wishlist": entry}})
    return {"product_id": product_id, "wished": True}


@router.delete("/api/wishlist/{product_id}")
async def remove_from_wishlist(product_id: str, claims: dict = Depends(require_customer)):
    await get_db().customers.update_one({"id": claims["sub"]}, {"$pull": {"wishlist": {"product_id": product_id}}})
    return {"product_id": product_id, "wished": False}
