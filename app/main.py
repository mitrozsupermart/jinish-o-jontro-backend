from contextlib import asynccontextmanager
from datetime import datetime, timezone
from uuid import uuid4
from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field

from app.auth_utils import (
    create_access_token,
    get_optional_customer,
    hash_password,
    require_admin,
    require_customer,
    require_role,
    verify_password,
)
from app.config import settings_env
from app.db import close_db, connect_db, get_db

DEFAULT_SETTINGS = {
    "_id": "default",
    "store_name": "Jinish O Jontro",
    "tagline": "Neighbourhood essentials, ready for pickup",
    "logo_url": "",
    "whatsapp_number": "",
    "upi_id": "",
    "upi_payee_name": "Jinish O Jontro",
    "shop_hours": {"open": "09:00", "close": "21:00"},
    "is_open": True,
    "pickup_slots": ["10:00 AM - 12:00 PM", "05:00 PM - 07:00 PM", "07:00 PM - 09:00 PM"],
    "banner_title": "Fresh Daily Essentials",
    "banner_subtitle": "Order ahead and pick up at the counter",
    "banner_image_url": "",
    "store_address": "",
    "maps_link": "",
    "map_lat": None,
    "map_lng": None,
    "category_order": [],
    "subcategory_images": [],
    "cancel_reasons": ["Item out of stock", "Store closing early", "Customer requested cancel"],
    "alert_tone": "default",
    "alert_tone_url": "",
    "alert_volume": 0.8,
    "terms_text": "Pickup orders are held during the selected slot. Payment is made at the counter.",
    "privacy_text": "We use your account and order details strictly to fulfill your orders.",
}


async def seed_defaults():
    db = get_db()
    existing_settings = await db.settings.find_one({"_id": "default"})
    if not existing_settings:
        await db.settings.insert_one(DEFAULT_SETTINGS)

    existing_admin = await db.admin_users.find_one({"email": settings_env.admin_email.lower()})
    if not existing_admin:
        await db.admin_users.insert_one(
            {
                "id": str(uuid4()),
                "email": settings_env.admin_email.lower(),
                "name": settings_env.admin_name,
                "role": "manager",
                "password_hash": hash_password(settings_env.admin_password),
            }
        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    try:
        await connect_db()
        await seed_defaults()
    except Exception as exc:
        print(f"Warning: Startup database initialization failed: {exc}")
    yield
    await close_db()

app = FastAPI(title="Jinish O Jontro API", version="0.2.0", lifespan=lifespan)
from app.routes_admin_catalog_orders import router as admin_catalog_orders_router

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
from app.routes_admin_catalog_orders import router as admin_catalog_orders_router
app.include_router(admin_catalog_orders_router)
from app.google_auth import router as google_auth_router
app.include_router(google_auth_router)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class EmailOtpSendRequest(BaseModel):
    email: EmailStr


class EmailOtpVerifyRequest(BaseModel):
    email: EmailStr
    code: str = Field(min_length=4, max_length=8)
    name: str | None = None


class CustomerProfileUpdate(BaseModel):
    name: str = Field(min_length=2, max_length=100)


class AdminLoginRequest(BaseModel):
    email: EmailStr
    password: str


class ProductCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    name_bn: str = ""
    category: str = Field(min_length=1, max_length=100)
    subcategory: str = ""
    unit: str = Field(default="1 unit", max_length=50)
    price: float = Field(ge=0)
    mrp: float = Field(ge=0)
    cost: float = Field(default=0, ge=0)
    stock: int = Field(default=0, ge=0)
    low_stock_at: int = Field(default=5, ge=0)
    image_url: str = ""
    is_active: bool = True
    is_private: bool = False


class OrderItemInput(BaseModel):
    product_id: str
    qty: int = Field(gt=0)


class OrderCreateRequest(BaseModel):
    items: list[OrderItemInput] = Field(min_length=1)
    pickup_slot: str = ""
    note: str = Field(default="", max_length=300)
    lang: str = Field(default="en", max_length=10)


class OrderStatusUpdateRequest(BaseModel):
    status: str
    cancel_reason: str = ""


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/api/settings")
async def get_settings():
    db = get_db()
    doc = await db.settings.find_one({"_id": "default"}, {"_id": 0})
    return doc or {k: v for k, v in DEFAULT_SETTINGS.items() if k != "_id"}


@app.put("/api/settings")
async def update_settings(payload: dict, _admin: dict = Depends(require_role(("manager",)))):
    db = get_db()
    clean_payload = {k: v for k, v in payload.items() if k != "_id"}
    await db.settings.update_one({"_id": "default"}, {"$set": clean_payload}, upsert=True)
    updated = await db.settings.find_one({"_id": "default"}, {"_id": 0})
    return updated


@app.post("/api/auth/customer/email/otp/send")
async def send_customer_otp(req: EmailOtpSendRequest):
    db = get_db()
    email = req.email.lower().strip()
    existing = await db.customers.find_one({"email": email})
    otp_code = "123456"
    await db.email_otps.update_one(
        {"email": email},
        {
            "$set": {
                "email": email,
                "code": otp_code,
                "attempts": 0,
                "created_at": now_iso(),
            }
        },
        upsert=True,
    )
    return {
        "expires_in": 300,
        "resend_in": 30,
        "is_new": existing is None,
        "dev_otp": otp_code,
    }


@app.post("/api/auth/customer/email/otp/verify")
async def verify_customer_otp(req: EmailOtpVerifyRequest):
    db = get_db()
    email = req.email.lower().strip()
    otp_doc = await db.email_otps.find_one({"email": email})
    if not otp_doc:
        raise HTTPException(status_code=400, detail="Request a verification code first")

    if otp_doc.get("attempts", 0) >= 3:
        raise HTTPException(status_code=400, detail="Too many attempts. Request a new code")

    if req.code.strip() != otp_doc.get("code"):
        await db.email_otps.update_one({"email": email}, {"$inc": {"attempts": 1}})
        raise HTTPException(status_code=400, detail="Invalid verification code")

    await db.email_otps.delete_one({"email": email})
    customer = await db.customers.find_one({"email": email})

    if not customer:
        if not req.name or len(req.name.strip()) < 2:
            raise HTTPException(status_code=400, detail="Name (min 2 characters) is required for new accounts")
        customer = {
            "id": str(uuid4()),
            "email": email,
            "name": req.name.strip(),
            "created_at": now_iso(),
        }
        await db.customers.insert_one(customer)

    token = create_access_token({"sub": customer["id"], "scope": "customer", "email": customer["email"]})
    return {
        "token": token,
        "customer": {"id": customer["id"], "email": customer["email"], "name": customer["name"]},
    }


@app.get("/api/auth/customer/me")
async def get_customer_me(claims: dict = Depends(require_customer)):
    db = get_db()
    customer = await db.customers.find_one({"id": claims["sub"]}, {"_id": 0, "id": 1, "email": 1, "name": 1})
    if not customer:
        raise HTTPException(status_code=404, detail="Customer not found")
    return customer


@app.put("/api/auth/customer/me")
async def update_customer_me(payload: CustomerProfileUpdate, claims: dict = Depends(require_customer)):
    db = get_db()
    name = payload.name.strip()
    res = await db.customers.update_one({"id": claims["sub"]}, {"$set": {"name": name}})
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail="Customer not found")
    customer = await db.customers.find_one({"id": claims["sub"]}, {"_id": 0, "id": 1, "email": 1, "name": 1})
    return customer


@app.delete("/api/auth/customer/me")
async def delete_customer_me(claims: dict = Depends(require_customer)):
    db = get_db()
    await db.customers.delete_one({"id": claims["sub"]})
    return {"deleted": True}


@app.post("/api/auth/admin/login")
async def admin_login(req: AdminLoginRequest):
    db = get_db()
    email = req.email.lower().strip()
    user = await db.admin_users.find_one({"email": email})
    if not user or not verify_password(req.password, user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = create_access_token(
        {"sub": user["id"], "scope": "admin", "role": user.get("role", "staff"), "email": user["email"]}
    )
    return {
        "token": token,
        "user": {
            "id": user["id"],
            "email": user["email"],
            "name": user["name"],
            "role": user.get("role", "staff"),
        },
    }


@app.get("/api/auth/admin/me")
async def admin_me(claims: dict = Depends(require_admin)):
    db = get_db()
    user = await db.admin_users.find_one(
        {"id": claims["sub"]}, {"_id": 0, "password_hash": 0}
    )
    if not user:
        raise HTTPException(status_code=401, detail="Admin account not found")
    return user


@app.get("/api/products")
async def list_products(
    include_inactive: bool = Query(default=False),
    _customer: dict | None = Depends(get_optional_customer),
):
    db = get_db()
    query = {} if include_inactive else {"is_active": True, "is_private": {"$ne": True}}
    docs = await db.products.find(query, {"_id": 0}).to_list(length=500)
    return docs


@app.post("/api/products", status_code=status.HTTP_201_CREATED)
async def create_product(payload: ProductCreateRequest, _admin: dict = Depends(require_admin)):
    db = get_db()
    product = {
        "id": str(uuid4()),
        **payload.model_dump(),
        "base_price": payload.price,
        "custom_price": False,
        "created_at": now_iso(),
    }
    await db.products.insert_one(product)
    product.pop("_id", None)
    return product


@app.post("/api/orders", status_code=status.HTTP_201_CREATED)
async def create_order(req: OrderCreateRequest, claims: dict = Depends(require_customer)):
    db = get_db()
    customer = await db.customers.find_one({"id": claims["sub"]})
    if not customer:
        raise HTTPException(status_code=404, detail="Customer account not found")

    deducted_items: list[dict] = []
    subtotal = 0.0

    for item in req.items:
        updated = await db.products.find_one_and_update(
            {
                "id": item.product_id,
                "is_active": True,
                "stock": {"$gte": item.qty},
            },
            {"$inc": {"stock": -item.qty}},
            return_document=True,
        )
        if not updated:
            for prev in deducted_items:
                await db.products.update_one({"id": prev["product_id"]}, {"$inc": {"stock": prev["qty"]}})
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Some items are out of stock or quantity changed. Refreshing basket.",
            )

        line_total = round(float(updated["price"]) * item.qty, 2)
        subtotal = round(subtotal + line_total, 2)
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

    order_no = f"JOJ-{str(uuid4())[:6].upper()}"
    order = {
        "id": str(uuid4()),
        "order_no": order_no,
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
    await db.orders.insert_one(order)
    order.pop("_id", None)
    return order


@app.get("/api/orders/mine")
async def my_orders(claims: dict = Depends(require_customer)):
    db = get_db()
    orders = (
        await db.orders.find({"customer_id": claims["sub"]}, {"_id": 0})
        .sort("created_at", -1)
        .to_list(length=200)
    )
    return orders


@app.get("/api/orders/{order_id}")
async def get_order(order_id: str, claims: dict = Depends(require_customer)):
    db = get_db()
    order = await db.orders.find_one({"id": order_id, "customer_id": claims["sub"]}, {"_id": 0})
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    return order


@app.get("/api/admin/orders")
async def admin_orders(limit: int = Query(default=300, le=500), _admin: dict = Depends(require_admin)):
    db = get_db()
    return await db.orders.find({}, {"_id": 0}).sort("created_at", -1).to_list(length=limit)


@app.patch("/api/admin/orders/{order_id}/status")
async def update_order_status(
    order_id: str,
    req: OrderStatusUpdateRequest,
    _admin: dict = Depends(require_admin),
):
    db = get_db()
    order = await db.orders.find_one({"id": order_id})
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")

    if order.get("status") in ("completed", "cancelled"):
        raise HTTPException(status_code=400, detail="Finished orders cannot be changed")

    if req.status == "cancelled" and order.get("status") != "cancelled":
        for item in order.get("items", []):
            await db.products.update_one({"id": item["product_id"]}, {"$inc": {"stock": item["qty"]}})

    await db.orders.update_one(
        {"id": order_id},
        {"$set": {"status": req.status, "cancel_reason": req.cancel_reason}},
    )
    updated = await db.orders.find_one({"id": order_id}, {"_id": 0})
    return updated

