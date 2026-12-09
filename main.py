from app.phone_auth import router as phone_auth_router
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="Jinish O Jontro API", version="0.1.0")

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.get("/api/settings")
def get_settings():
    return {"store_name": "Jinish O Jontro", "tagline": "Neighbourhood essentials, ready for pickup", "is_open": True, "shop_hours": {"open": "09:00", "close": "21:00"}, "pickup_slots": ["10:00 AM - 12:00 PM", "05:00 PM - 07:00 PM", "07:00 PM - 09:00 PM"], "banner_title": "Fresh Daily Essentials", "banner_subtitle": "Order ahead and pick up at the counter", "terms_text": "Terms and conditions apply.", "privacy_text": "Privacy policy applies."}

