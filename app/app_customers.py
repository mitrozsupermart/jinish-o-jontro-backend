"""
App sign-up list for the console's Customers page (the POS add-on syncs from here).

Wired to this backend: MongoDB via app.db.get_db, auth via app.auth_utils.

Route:
  GET /api/admin/app-customers   admin   ?limit=1000 (max 1000)
       -> [ {"id", "email", "name", "phone", "created_at", "reset_requested", "has_password"}, ... ]  newest first

main.py needs (see MAIN_PY_EDITS.txt, NEW EDIT F):

    from app.app_customers import router as app_customers_router
    app.include_router(app_customers_router)
"""

from fastapi import APIRouter, Depends, Query

from app.auth_utils import require_admin
from app.db import get_db

router = APIRouter()


@router.get("/api/admin/app-customers")
async def list_app_customers(
    limit: int = Query(default=1000, ge=1, le=1000),
    admin: dict = Depends(require_admin),
):
    db = get_db()
    cursor = (
        db.customers.find(
            {},
            {"_id": 0, "id": 1, "email": 1, "name": 1, "phone": 1, "created_at": 1, "reset_requested": 1, "password_hash": 1},
        )
        .sort([("created_at", -1), ("_id", -1)])
        .limit(limit)
    )
    rows = await cursor.to_list(length=limit)
    for r in rows:
        r.setdefault("email", "")
        r.setdefault("name", "")
        r.setdefault("phone", "")
        r.setdefault("created_at", "")
        r.setdefault("reset_requested", False)
        r["has_password"] = bool(r.pop("password_hash", None))
    return rows
