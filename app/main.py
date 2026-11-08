from fastapi import FastAPI, HTTPException, Header
from typing import Optional

app = FastAPI(
    title="KeenSafe API Security Lab - REST Services",
    description="OWASP API Top 10 BOLA & Excessive Data Exposure Senaryoları",
    version="1.0.0"
)

# Grup 9 için sentetik veri simülasyonu[cite: 1, 2]
USERS_DB = {
    1: {
        "id": 1, 
        "username": "admin", 
        "role": "admin", 
        "credit_card": "4532-xxxx-xxxx-1121",
        "password_hash": "$2y$10$adminhash"
    },
    2: {
        "id": 2, 
        "username": "burak", 
        "role": "user", 
        "credit_card": "5412-xxxx-xxxx-9988",
        "password_hash": "$2y$10$burakhash"
    }
}

# ---------------------------------------------------------
# POZİTİF TEST: ZAFİYETLİ ENDPOINT[cite: 1, 2]
# ---------------------------------------------------------
@app.get("/api/v1/users/{target_id}/vulnerable")
def get_user_vulnerable(target_id: int):
    """
    ZAFİYET 1 (BOLA): İstek atan kullanıcının kim olduğu kontrol edilmiyor. Normal bir kullanıcı 'target_id' değerini 1 yaparak admin'in verilerine erişebilir.
    ZAFİYET 2 (Excessive Data Exposure): Geri dönen veride şifre hash'i ve kredi kartı gibi hassas bilgiler filtrelenmeden dışarı aktarılıyor.
    """
    if target_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı")
    
    return {"status": "success", "data": USERS_DB[target_id]}

# ---------------------------------------------------------
# NEGATİF TEST: GÜVENLİ ENDPOINT[cite: 1, 2]
# ---------------------------------------------------------
@app.get("/api/v1/users/{target_id}/secure")
def get_user_secure(target_id: int, current_user_id: str = Header(..., alias="X-Authorization")):
    """
    YAMA 1 (BOLA Fix): Header'dan gelen kimlik (JWT simülasyonu) ile talep edilen hedef ID eşleşiyor mu kontrol edilir.
    YAMA 2 (Data Fix): Sadece izin verilen güvenli alanlar döndürülür (şifre ve kart gizlenir).
    """
    # Basit JWT kimlik çözme simülasyonu (Örn: "Bearer 2" -> 2)
    try:
        logged_in_id = int(current_user_id.replace("Bearer ", ""))
    except ValueError:
        raise HTTPException(status_code=401, detail="Geçersiz token formatı")

    # BOLA KONTROLÜ: Kişi sadece kendi verisini görebilir
    if logged_in_id != target_id:
        raise HTTPException(status_code=403, detail="Bu veriyi görme yetkiniz yok (BOLA Engellendi)")

    if target_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı")
    
    user_data = USERS_DB[target_id]
    
    # EXCESSIVE DATA EXPOSURE KONTROLÜ: Sadece güvenli veriler döndürülür
    safe_response = {
        "id": user_data["id"],
        "username": user_data["username"],
        "role": user_data["role"]
    }
    
    return {"status": "success", "data": safe_response}

# ---------------------------------------------------------
# POZİTİF TEST (BFLA): ZAFİYETLİ YÖNETİCİ ENDPOINT'İ
# ---------------------------------------------------------

@app.delete("/api/v1/admin/users/{target_id}/vulnerable")
def delete_user_vulnerable(target_id: int, current_user_id: str = Header(..., alias="X-Authorization")):
    """
    ZAFİYET (BFLA): İstek atan kişinin sisteme giriş yapıp yapmadığına bakılıyor (Authentication var),
    ancak bu kişinin 'admin' rolüne sahip olup olmadığı kontrol edilmiyor (Authorization yok).
    Normal bir kullanıcı bu endpoint'i tetikleyip hesap silebilir.
    """
    try:
        logged_in_id = int(current_user_id.replace("Bearer ", ""))
    except ValueError:
        raise HTTPException(status_code=401, detail="Geçersiz token formatı")
        
    if logged_in_id not in USERS_DB:
        raise HTTPException(status_code=401, detail="Kullanıcı bulunamadı")
        
    if target_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="Silinecek hedef kullanıcı bulunamadı")
        
    # ZAFİYET: Rol kontrolü (if role == 'admin') yapılmadan işlem onaylanıyor
    return {"status": "success", "message": f"{target_id} ID'li kullanıcı silindi (BFLA tetiklendi!)"}


# ---------------------------------------------------------
# NEGATİF TEST (BFLA FİX): GÜVENLİ YÖNETİCİ ENDPOINT'İ
# ---------------------------------------------------------
@app.delete("/api/v1/admin/users/{target_id}/secure")
def delete_user_secure(target_id: int, current_user_id: str = Header(..., alias="X-Authorization")):
    """
    YAMA (BFLA Fix): İstek atan kişinin rolünün 'admin' olup olmadığı açıkça kontrol ediliyor.
    Normal kullanıcılar 403 Forbidden hatası alır.
    """
    try:
        logged_in_id = int(current_user_id.replace("Bearer ", ""))
    except ValueError:
        raise HTTPException(status_code=401, detail="Geçersiz token formatı")
        
    if logged_in_id not in USERS_DB:
        raise HTTPException(status_code=401, detail="Kullanıcı bulunamadı")
        
    # BFLA KONTROLÜ: Kullanıcının rolü admin mi?
    user_role = USERS_DB[logged_in_id].get("role")
    if user_role != "admin":
        raise HTTPException(status_code=403, detail="Admin yetkisi gerektirir (BFLA Engellendi)")
        
    if target_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="Silinecek hedef kullanıcı bulunamadı")
        
    return {"status": "success", "message": f"{target_id} ID'li kullanıcı güvenli bir şekilde silindi"}