from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.auth_utils import require_admin
from app.db import get_db

router = APIRouter(prefix="/api", tags=["Admin Catalog"])


class ProductUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1)
    name_bn: Optional[str] = None
    category: Optional[str] = None
    subcategory: Optional[str] = None
    unit: Optional[str] = None
    price: Optional[float] = Field(default=None, ge=0)
    mrp: Optional[float] = Field(default=None, ge=0)
    cost: Optional[float] = Field(default=None, ge=0)
    stock: Optional[int] = Field(default=None, ge=0)
    low_stock_at: Optional[int] = Field(default=None, ge=0)
    image_url: Optional[str] = None
    is_active: Optional[bool] = None
    is_private: Optional[bool] = None
    images: Optional[list[str]] = None
    description: Optional[str] = None
    description_bn: Optional[str] = None
    deliverable: Optional[bool] = None


def _clean_doc(doc: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not doc:
        return None
    cleaned = dict(doc)
    cleaned.pop("_id", None)
    return cleaned


@router.patch("/products/{product_id}")
async def update_product(
    product_id: str,
    payload: ProductUpdateRequest,
    admin: dict = Depends(require_admin),
) -> Dict[str, Any]:
    db = get_db()
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No fields provided for update",
        )

    updates["updated_at"] = datetime.now(timezone.utc).isoformat()
    updates["updated_by"] = admin.get("email")

    result = await db.products.find_one_and_update(
        {"id": product_id},
        {"$set": updates},
        return_document=True,
    )
    if not result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Product '{product_id}' not found",
        )

    return _clean_doc(result)


@router.delete("/products/{product_id}")
async def delete_product(
    product_id: str,
    _admin: dict = Depends(require_admin),
) -> Dict[str, Any]:
    db = get_db()
    deleted = await db.products.find_one_and_delete({"id": product_id})
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Product '{product_id}' not found",
        )

    return {
        "deleted": True,
        "id": product_id,
        "name": deleted.get("name"),
    }
