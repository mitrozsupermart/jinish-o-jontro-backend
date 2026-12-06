"""
Home delivery (cash on delivery) + saved addresses + order payments.
Wired to this backend: MongoDB via app.db.get_db, auth via app.auth_utils.

Routes:
  GET    /api/addresses                       customer  -> [Address, ...]
  POST   /api/addresses                       customer  -> Address
  PUT    /api/addresses/{address_id}          customer  -> Address
  DELETE /api/addresses/{address_id}          customer  -> {"id": ..., "deleted": true}
  POST   /api/orders                          customer  (replaces the one in main.py)
         pickup orders behave exactly as before; adds order_type "delivery" + address_id
  PATCH  /api/admin/orders/{order_id}/status  admin     (replaces the one in main.py)
         adds "shipped" (delivery orders) with courier_name, tracking_number, tracking_url
  PATCH  /api/admin/orders/{order_id}/payment admin     {"method": "cash"|"upi"|"cod", "amount": 123.0}

Saved addresses live on the customer document ("addresses" list), so deleting the account
deletes them too. Settings keys (delivery_enabled, delivery_fee, free_delivery_above,
min_delivery_order, blocked_pincodes) are saved by your existing PUT /api/settings.

main.py must include this router BEFORE any other router, so these routes win.
"""

import re
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator

from app.auth_utils import require_admin, require_customer
from app.db import get_db

router = APIRouter()

MAX_ADDRESSES = 10
PIN_RE = re.compile(r"^\d{6}$")
PHONE_RE = re.compile(r"^\+?\d{10,13}$")

PICKUP_FLOW = ["placed", "accepted", "packing", "ready", "awaiting_payment", "completed"]
DELIVERY_FLOW = ["placed", "accepted", "packing", "shipped", "completed"]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


async def _settings() -> dict:
    return await get_db().settings.find_one({"_id": "default"}, {"_id": 0}) or {}


# ---- Saved addresses --------------------------------------------------------------------

class AddressIn(BaseModel):
    label: str = Field(default="Home", max_length=30)
    receiver_name: str = Field(min_length=1, max_length=80)
    phone: str
    line1: str = Field(min_length=3, max_length=200)
    landmark: str = Field(default="", max_length=120)
    city: str = Field(min_length=2, max_length=60)
    state: str = Field(min_length=2, max_length=60)
    pincode: str

    @field_validator("label", "receiver_name", "line1", "landmark", "city", "state", mode="before")
    @classmethod
    def _strip(cls, v):
        return (v or "").strip() if isinstance(v, str) or v is None else v

    @field_validator("phone", mode="before")
    @classmethod
    def _phone(cls, v):
        digits = re.sub(r"[\s\-()]", "", str(v or ""))
        if not PHONE_RE.match(digits):
            raise ValueError("Enter a valid phone number")
        return digits

    @field_validator("pincode", mode="before")
    @classmethod
    def _pin(cls, v):
        pin = str(v or "").strip()
        if not PIN_RE.match(pin):
            raise ValueError("PIN code must be 6 digits")
        return pin


def address_text(a: dict) -> str:
    parts = [
        a.get("line1", ""),
        f"Near {a['landmark']}" if a.get("landmark") else "",
        a.get("city", ""),
        a.get("state", ""),
        f"PIN {a.get('pincode', '')}",
    ]
    return ", ".join(p for p in parts if p)


async def _load_addresses(customer_id: str) -> list[dict]:
    doc = await get_db().customers.find_one({"id": customer_id}, {"_id": 0, "addresses": 1})
    if doc is None:
        raise HTTPException(status_code=404, detail="Customer not found")
    return list(doc.get("addresses") or [])


async def _save_addresses(customer_id: str, items: list[dict]) -> None:
    await get_db().customers.update_one({"id": customer_id}, {"$set": {"addresses": items}})


@router.get("/api/addresses")
async def list_addresses(claims: dict = Depends(require_customer)):
    return await _load_addresses(claims["sub"])


@router.post("/api/addresses")
async def add_address(body: AddressIn, claims: dict = Depends(require_customer)):
    items = await _load_addresses(claims["sub"])
    if len(items) >= MAX_ADDRESSES:
        raise HTTPException(status_code=400, detail=f"You can save up to {MAX_ADDRESSES} addresses")
    item = {"id": str(uuid4()), **body.model_dump(), "created_at": now_iso()}
    await _save_addresses(claims["sub"], [item, *items])
    return item


@router.put("/api/addresses/{address_id}")
async def update_address(address_id: str, body: AddressIn, claims: dict = Depends(require_customer)):
    items = await _load_addresses(claims["sub"])
    for i, a in enumerate(items):
        if a.get("id") == address_id:
            items[i] = {**a, **body.model_dump(), "updated_at": now_iso()}
            await _save_addresses(claims["sub"], items)
            return items[i]
    raise HTTPException(status_code=404, detail="Address not found")


@router.delete("/api/addresses/{address_id}")
async def delete_address(address_id: str, claims: dict = Depends(require_customer)):
    items = await _load_addresses(claims["sub"])
    kept = [a for a in items if a.get("id") != address_id]
    if len(kept) != len(items):
        await _save_addresses(claims["sub"], kept)
    return {"id": address_id, "deleted": True}


# ---- Orders -----------------------------------------------------------------------------

class OrderItemInput(BaseModel):
    product_id: str
    qty: int = Field(gt=0)


class OrderCreateRequest(BaseModel):
    items: list[OrderItemInput] = Field(min_length=1)
    pickup_slot: str = ""
    note: str = Field(default="", max_length=300)
    lang: str = Field(default="en", max_length=10)
    order_type: str = "pickup"
    address_id: str = ""


def delivery_fee_for(settings: dict, item_total: float) -> float:
    fee = float(settings.get("delivery_fee") or 0)
    free_above = float(settings.get("free_delivery_above") or 0)
    if free_above > 0 and item_total >= free_above:
        return 0.0
    return max(0.0, round(fee, 2))


async def _delivery_fields(customer: dict, req: OrderCreateRequest, products: list[dict], item_total: float) -> dict:
    """Checks a delivery order and returns the fields to store. Raises 400 with a readable reason."""
    kind = (req.order_type or "pickup").strip().lower()
    if kind not in ("pickup", "delivery"):
        raise HTTPException(status_code=400, detail="order_type must be pickup or delivery")
    if kind == "pickup":
        return {"order_type": "pickup", "delivery_fee": 0.0}

    settings = await _settings()
    if not settings.get("delivery_enabled"):
        raise HTTPException(status_code=400, detail="Home delivery is not available right now")

    pickup_only = [p.get("name", "item") for p in products if p.get("deliverable") is False]
    if pickup_only:
        raise HTTPException(status_code=400, detail="Pickup only: " + ", ".join(pickup_only))

    minimum = float(settings.get("min_delivery_order") or 0)
    if minimum > 0 and item_total < minimum:
        raise HTTPException(status_code=400, detail=f"Delivery needs an order of at least ₹{minimum:g}")

    if not req.address_id:
        raise HTTPException(status_code=400, detail="Choose a delivery address")
    addr = next((a for a in (customer.get("addresses") or []) if a.get("id") == req.address_id), None)
    if addr is None:
        raise HTTPException(status_code=400, detail="That address no longer exists")

    blocked = {str(p).strip() for p in (settings.get("blocked_pincodes") or [])}
    if str(addr.get("pincode", "")) in blocked:
        raise HTTPException(status_code=400, detail=f"We don't deliver to PIN {addr.get('pincode')} yet")

    return {
        "order_type": "delivery",
        "address_id": req.address_id,
        "delivery_address": address_text(addr),
        "receiver_name": addr.get("receiver_name", ""),
        "phone": addr.get("phone", ""),
        "delivery_fee": delivery_fee_for(settings, item_total),
        "payment_method": "cod",
        "pickup_slot": "",
    }


@router.post("/api/orders", status_code=status.HTTP_201_CREATED)
async def create_order(req: OrderCreateRequest, claims: dict = Depends(require_customer)):
    db = get_db()
    customer = await db.customers.find_one({"id": claims["sub"]})
    if not customer:
        raise HTTPException(status_code=404, detail="Customer account not found")

    deducted_items: list[dict] = []
    deducted_products: list[dict] = []
    subtotal = 0.0

    async def restock():
        for prev in deducted_items:
            await db.products.update_one({"id": prev["product_id"]}, {"$inc": {"stock": prev["qty"]}})

    for item in req.items:
        updated = await db.products.find_one_and_update(
            {"id": item.product_id, "is_active": True, "stock": {"$gte": item.qty}},
            {"$inc": {"stock": -item.qty}},
            return_document=True,
        )
        if not updated:
            await restock()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Some items are out of stock or quantity changed. Refreshing basket.",
            )
        line_total = round(float(updated["price"]) * item.qty, 2)
        subtotal = round(subtotal + line_total, 2)
        deducted_products.append(updated)
        deducted_items.append(
            {
                "product_id": updated["id"],
                "name": updated["name"],
                "name_bn": updated.get("name_bn", ""),
                "unit": updated.get("unit", ""),
                "price": updated["price"],
                "qty": item.qty,
                "line_total": line_total,
            }
        )

    try:
        extra = await _delivery_fields(customer, req, deducted_products, subtotal)
    except HTTPException:
        await restock()
        raise

    order = {
        "id": str(uuid4()),
        "order_no": f"JOJ-{str(uuid4())[:6].upper()}",
        "customer_id": customer["id"],
        "customer_name": customer["name"],
        "customer_email": customer["email"],
        "items": deducted_items,
        "subtotal": subtotal,
        "total": subtotal,
        "amount_paid": 0.0,
        "payment_status": "unpaid",
        "payment_method": None,
        "status": "placed",
        "pickup_slot": req.pickup_slot,
        "note": req.note,
        "lang": req.lang,
        "after_hours": False,
        "cancel_reason": "",
        "created_at": now_iso(),
    }
    order.update(extra)
    order["total"] = round(subtotal + float(extra.get("delivery_fee") or 0), 2)

    await db.orders.insert_one(order)
    order.pop("_id", None)
    return order


class OrderStatusUpdateRequest(BaseModel):
    status: str
    cancel_reason: str = ""
    courier_name: str = ""
    tracking_number: str = ""
    tracking_url: str = ""


@router.patch("/api/admin/orders/{order_id}/status")
async def update_order_status(order_id: str, req: OrderStatusUpdateRequest, _admin: dict = Depends(require_admin)):
    db = get_db()
    order = await db.orders.find_one({"id": order_id})
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    if order.get("status") in ("completed", "cancelled"):
        raise HTTPException(status_code=400, detail="Finished orders cannot be changed")

    delivery = (order.get("order_type") or "pickup") == "delivery"
    if req.status != "cancelled":
        flow = DELIVERY_FLOW if delivery else PICKUP_FLOW
        if req.status not in flow:
            kind = "delivery" if delivery else "pickup"
            raise HTTPException(status_code=400, detail=f"'{req.status}' is not a step for {kind} orders")

    changes: dict = {"status": req.status, "cancel_reason": req.cancel_reason, "updated_at": now_iso()}

    if req.status == "shipped":
        courier = req.courier_name.strip()
        number = req.tracking_number.strip()
        url = req.tracking_url.strip()
        if not courier or not number:
            raise HTTPException(status_code=400, detail="Courier name and tracking number are required to mark shipped")
        if url and not url.startswith(("https://", "http://")):
            raise HTTPException(status_code=400, detail="Tracking link must start with https://")
        changes.update(
            courier_name=courier[:100],
            tracking_number=number[:100],
            tracking_url=url[:500],
            shipped_at=now_iso(),
        )

    if req.status == "completed" and delivery:
        changes["delivered_at"] = now_iso()

    if req.status == "cancelled":
        for item in order.get("items", []):
            await db.products.update_one({"id": item["product_id"]}, {"$inc": {"stock": item["qty"]}})

    await db.orders.update_one({"id": order_id}, {"$set": changes})
    return await db.orders.find_one({"id": order_id}, {"_id": 0})


class PaymentIn(BaseModel):
    method: str
    amount: float = Field(gt=0)

    @field_validator("method")
    @classmethod
    def _method(cls, v):
        if v not in ("cash", "upi", "cod"):
            raise ValueError("method must be cash, upi or cod")
        return v


@router.patch("/api/admin/orders/{order_id}/payment")
async def record_order_payment(order_id: str, body: PaymentIn, admin: dict = Depends(require_admin)):
    db = get_db()
    order = await db.orders.find_one({"id": order_id}, {"_id": 0})
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    if order.get("status") == "cancelled":
        raise HTTPException(status_code=400, detail="This order is cancelled")

    total = float(order.get("total") or 0)
    paid = float(order.get("amount_paid") or 0)
    amount = round(body.amount, 2)
    if paid + amount > total + 0.01:
        raise HTTPException(status_code=400, detail=f"Only ₹{max(0.0, total - paid):g} is left to pay")

    new_paid = round(paid + amount, 2)
    payment = {"method": body.method, "amount": amount, "at": now_iso(), "by": admin.get("email", "")}
    await db.orders.update_one(
        {"id": order_id},
        {
            "$push": {"payments": payment},
            "$set": {
                "amount_paid": new_paid,
                "payment_method": body.method,
                "payment_status": "paid" if new_paid >= total - 0.01 else "partial",
            },
        },
    )
    return await db.orders.find_one({"id": order_id}, {"_id": 0})
