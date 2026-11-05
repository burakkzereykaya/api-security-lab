from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import jwt

app = FastAPI(
    title="KeenSafe API Security Lab",
    description="OWASP API Top 10 zafiyetlerini barındıran test laboratuvarı",
    version="1.0.0"
)

SECRET_KEY = "keensafe_super_secret_key"

# Sentetik veritabanı simülasyonu (Normalde PostgreSQL'den çekilir)
USERS_DB = {
    1: {
        "id": 1, 
        "username": "admin", 
        "role": "admin", 
        "email": "admin@keensafe.local", 
        "password_hash": "$2y$10$adminhashample", 
        "credit_card": "4532-xxxx-xxxx-1121"
    },
    2: {
        "id": 2, 
        "username": "burak", 
        "role": "user", 
        "email": "burak@keensafe.local", 
        "password_hash": "$2y$10$burakhashample", 
        "credit_card": "5412-xxxx-xxxx-9988"
    }
}

class LoginRequest(BaseModel):
    username: str

@post("/api/v1/auth/login")
def login(req: LoginRequest):
    """
    Zafiyetli Kimlik Doğrulama Örneği: Şifre sormadan doğrudan JWT üretir.
    """
    token = jwt.encode({"sub": req.username, "role": "user"}, SECRET_KEY, algorithm="HS256")
    return {"access_token": token, "token_type": "bearer"}

@app.get("/api/v1/users/{user_id}")
def get_user_profile(user_id: int):
    """
    BOLA (Broken Object Level Authorization) ve Excessive Data Exposure Örneği:
    Herhangi bir yetki kontrolü yapılmadan (Auth token denetlenmeden) URL'deki ID değiştirilerek 
    başka bir kullanıcının şifre hash'i ve kredi kartı gibi hassas verilerine erişilebilir.
    """
    if user_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı")
    
    # Veri filtrelemesi yapılmadığı için şifre hash'i ve kart bilgileri dışarı sızar
    return {
        "status": "success",
        "data": USERS_DB[user_id]
    }