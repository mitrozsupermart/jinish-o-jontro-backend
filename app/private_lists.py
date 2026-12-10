from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator

from app.auth_utils import get_optional_customer, require_admin, require_role
from app.db import get_db

router = APIRouter()

MAX_LISTS = 200
MAX_ITEMS = 1000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _covers(lst: dict, p: dict) -> bool:
    if p.get("id") in (lst.get("product_ids") or []):
        return True
    cat = (p.get("category") or "").strip()
    if cat and cat in (lst.get("categories") or []):
        return True
    sub = (p.get("subcategory") or "").strip()
    if cat and sub:
        for s in lst.get("subcategories") or []:
            if (s.get("category") or "").strip() == cat and (s.get("subcategory") or "").strip() == sub:
                return True
    return False


async def _all_lists() -> list[dict]:
    return await get_db().private_lists.find({}, {"_id": 0}).to_list(length=MAX_LISTS)


async def _allowed_list_ids(customer_id: str | None) -> set[str]:
    if not customer_id:
        return set()
    doc = await get_db().customers.find_one({"id": customer_id}, {"_id": 0, "private_list_ids": 1})
    return set((doc or {}).get("private_list_ids") or [])


def _visible(p: dict, lists: list[dict], allowed: set[str]) -> bool:
    covering = [l for l in lists if _covers(l, p)]
    if not p.get("is_private") and not covering:
        return True
    return any(l.get("id") in allowed for l in covering)


async def filter_visible(products: list[dict], customer_id: str | None) -> list[dict]:
    lists = await _all_lists()
    allowed = await _allowed_list_ids(customer_id)
    return [p for p in products if _visible(p, lists, allowed)]


async def visible_product_ids(customer_id: str | None, product_ids: list[str]) -> set[str]:
    """Ids from product_ids that are active and this customer may see."""
    if not product_ids:
        return set()
    docs = await get_db().products.find(
        {"id": {"$in": list(set(product_ids))}, "is_active": True},
        {"_id": 0, "id": 1, "category": 1, "subcategory": 1, "is_private": 1},
    ).to_list(length=len(product_ids) + 10)
    return {p["id"] for p in await filter_visible(docs, customer_id)}


@router.get("/api/products")
async def list_products(
    include_inactive: bool = Query(default=False),
    customer: dict | None = Depends(get_optional_customer),
):
    db = get_db()
    if include_inactive:
        return await db.products.find({}, {"_id": 0}).to_list(length=1000)
    docs = await db.products.find({"is_active": True}, {"_id": 0}).to_list(length=1000)
    customer_id = (customer.get("sub") or customer.get("id")) if isinstance(customer, dict) else None
    return await filter_visible(docs, customer_id)


class SubcategoryRef(BaseModel):
    category: str = Field(min_length=1, max_length=100)
    subcategory: str = Field(min_length=1, max_length=100)


class PrivateListIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    product_ids: list[str] = Field(default_factory=list, max_length=MAX_ITEMS)
    categories: list[str] = Field(default_factory=list, max_length=200)
    subcategories: list[SubcategoryRef] = Field(default_factory=list, max_length=500)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Name is required")
        return v

    @field_validator("product_ids", "categories")
    @classmethod
    def _dedupe(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for x in v:
            x = (x or "").strip()
            if x and x not in out:
                out.append(x)
        return out


def _doc_from(body: PrivateListIn) -> dict:
    seen: set[tuple[str, str]] = set()
    subs = []
    for s in body.subcategories:
        key = (s.category.strip(), s.subcategory.strip())
        if key not in seen:
            seen.add(key)
            subs.append({"category": key[0], "subcategory": key[1]})
    return {"name": body.name, "product_ids": body.product_ids, "categories": body.categories, "subcategories": subs}


async def _with_customers(lists: list[dict]) -> list[dict]:
    ids = [l["id"] for l in lists]
    holders = await get_db().customers.find(
        {"private_list_ids": {"$in": ids}}, {"_id": 0, "id": 1, "private_list_ids": 1}
    ).to_list(length=5000)
    for l in lists:
        l["customer_ids"] = [c["id"] for c in holders if l["id"] in (c.get("private_list_ids") or [])]
    return lists


@router.get("/api/admin/private-lists")
async def get_lists(_admin: dict = Depends(require_admin)):
    lists = await get_db().private_lists.find({}, {"_id": 0}).sort("name", 1).to_list(length=MAX_LISTS)
    return await _with_customers(lists)


@router.post("/api/admin/private-lists", status_code=201)
async def create_list(body: PrivateListIn, _m: dict = Depends(require_role(("manager",)))):
    db = get_db()
    if await db.private_lists.count_documents({}) >= MAX_LISTS:
        raise HTTPException(status_code=400, detail="Too many private lists")
    doc = {"id": str(uuid4()), **_doc_from(body), "created_at": _now(), "updated_at": _now()}
    await db.private_lists.insert_one(doc)
    doc.pop("_id", None)
    doc["customer_ids"] = []
    return doc


@router.put("/api/admin/private-lists/{list_id}")
async def update_list(list_id: str, body: PrivateListIn, _m: dict = Depends(require_role(("manager",)))):
    db = get_db()
    res = await db.private_lists.update_one({"id": list_id}, {"$set": {**_doc_from(body), "updated_at": _now()}})
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail="Private list not found")
    doc = await db.private_lists.find_one({"id": list_id}, {"_id": 0})
    return (await _with_customers([doc]))[0]


@router.delete("/api/admin/private-lists/{list_id}")
async def delete_list(list_id: str, _m: dict = Depends(require_role(("manager",)))):
    db = get_db()
    res = await db.private_lists.delete_one({"id": list_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Private list not found")
    await db.customers.update_many({"private_list_ids": list_id}, {"$pull": {"private_list_ids": list_id}})
    return {"deleted": True}


class CustomerListsIn(BaseModel):
    list_ids: list[str] = Field(default_factory=list, max_length=MAX_LISTS)


@router.get("/api/admin/private-lists/customer/{customer_id}")
async def get_customer_lists(customer_id: str, _admin: dict = Depends(require_admin)):
    doc = await get_db().customers.find_one({"id": customer_id}, {"_id": 0, "private_list_ids": 1})
    if doc is None:
        raise HTTPException(status_code=404, detail="Customer not found")
    return {"customer_id": customer_id, "list_ids": doc.get("private_list_ids") or []}


@router.put("/api/admin/private-lists/customer/{customer_id}")
async def set_customer_lists(customer_id: str, body: CustomerListsIn, _m: dict = Depends(require_role(("manager",)))):
    db = get_db()
    wanted = list(dict.fromkeys(x for x in body.list_ids if x))
    existing = {l["id"] for l in await db.private_lists.find({"id": {"$in": wanted}}, {"_id": 0, "id": 1}).to_list(length=MAX_LISTS)}
    unknown = [x for x in wanted if x not in existing]
    if unknown:
        raise HTTPException(status_code=400, detail="One of those private lists no longer exists. Refresh and try again.")
    res = await db.customers.update_one({"id": customer_id}, {"$set": {"private_list_ids": wanted}})
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail="Customer not found")
    return {"customer_id": customer_id, "list_ids": wanted}
