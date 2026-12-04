from fastapi import FastAPI, HTTPException, Header,Request,Body,File, UploadFile,Body,Cookie,WebSocket,WebSocketDisconnect
from pydantic import BaseModel
from typing import Optional
import time
import urllib.request
from urllib.parse import urlparse
import jwt
import os
import subprocess
import ipaddress
from fastapi.responses import RedirectResponse,PlainTextResponse,JSONResponse,HTMLResponse,Response
import pickle
import base64
import re
from jinja2 import Template
import asyncio
import jwt
import random
import secrets
import xml.etree.ElementTree as ET
import hashlib
import posixpath
import copy
import hmac
import json
import tempfile
import gzip
import zlib
import html
from typing import Optional
from typing import Any
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
import binascii

app = FastAPI(
    title="KeenSafe API Security Lab - REST Services",
    description="OWASP API Top 10 BOLA & Excessive Data Exposure Senaryoları",
    version="1.0.0"
)

WEAK_SECRET = "12345"
SECURE_SECRET = "super-secure-random-environment-key-xyz-987654321"
SIMULATED_PUBLIC_KEY = "public-key-string-example"
PUBLIC_KEY_SIM = "keensafe_public_key_pem_data"
AUDIT_LOGS=[]
INSECURE_APP_LOGS = []
SECURE_APP_LOGS = []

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

class ImportDataModel(BaseModel):
    payload_base64: str

class EmailUpdateRequest(BaseModel):
    new_email: str

class SecureEmailUpdateRequest(BaseModel):
    new_email: str
    csrf_token: str  

class UserUpdatePayload(BaseModel):
    username: Optional[str] = None
    email: Optional[str] = None
    role: Optional[str] = "user"  # Zafiyete ve kötüye kullanıma açık alan
    is_admin: Optional[bool] = False

class TokenRequest(BaseModel):
    token: str

class UserRecord(BaseModel):
    id: int
    username: str
    email: str
    internal_token : str

SAMPLE_USERS = {
    1: UserRecord(id=1, username="burak", email="burak@keensafe.local", internal_token="tok_internal_001")
}

class ConfigUpdate(BaseModel):
    maintenance_mode: bool

class TokenVerifyPayload(BaseModel):
    token: str    

class GraphQLQuery(BaseModel):
    query: str

class OAuthExchangeRequest(BaseModel):
    code: str
    code_verifier: Optional[str] = None
    expected_challenge: Optional[str] = None


class LoginAuditPayload(BaseModel):
    username: str
    password: str
    api_key: str    

class WSConnectSimulation(BaseModel):
    message: str
    origin: Optional[str] = None

# ---------------------------------------------------------
# YARDIMCI ENDPOINT: CTF TEST PAYLOAD ÜRETİCİ
# ---------------------------------------------------------
@app.get("/api/v1/data/helper/generate_payload")
def generate_pickle_payload():
    """
    Sistemin kendi Python versiyonunu kullanarak 'Insecure Deserialization'
    testi için %100 uyumlu, zararsız bir base64 payload üretir.
    """
    import pickle
    import base64
    
    # Zararsız test verimiz
    payload = {"hacked": True}
    
    # Veriyi serileştir ve base64'e çevir
    pickled_data = pickle.dumps(payload)
    b64_string = base64.b64encode(pickled_data).decode('utf-8')
    
    return {"status": "success", "payload_base64": b64_string}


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


# ---------------------------------------------------------
# DTO (Data Transfer Object) MODELLERİ
# ---------------------------------------------------------
class UserUpdateVulnerable(BaseModel):
    username: Optional[str] = None
    role: Optional[str] = None  # ZAFİYET: Rol alanı dışarıdan gelen istekle güncellenmeye açık

class UserUpdateSecure(BaseModel):
    username: Optional[str] = None
    # YAMA: 'role' alanı Pydantic modeline bilerek eklenmedi. Kullanıcı JSON'da gönderse bile FastAPI bunu yoksayar (Whitelist yaklaşımı).

# ---------------------------------------------------------
# POZİTİF TEST (MASS ASSIGNMENT): ZAFİYETLİ GÜNCELLEME
# ---------------------------------------------------------
@app.put("/api/v1/users/{target_id}/vulnerable")
def update_user_vulnerable(
    target_id: int, 
    user_update: UserUpdateVulnerable, 
    current_user_id: str = Header(..., alias="X-Authorization")
):
    try:
        logged_in_id = int(current_user_id.replace("Bearer ", ""))
    except ValueError:
        raise HTTPException(status_code=401, detail="Geçersiz token formatı")

    # BOLA'yı engelliyoruz ki sadece Mass Assignment zafiyetine odaklanabilelim
    if logged_in_id != target_id:
        raise HTTPException(status_code=403, detail="BOLA Engellendi: Sadece kendi profilinizi güncelleyebilirsiniz")

    if target_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı")
        
    user = USERS_DB[target_id]
    
    # ZAFİYET (Mass Assignment): Kullanıcıdan gelen tüm alanlar körü körüne veritabanına yazılıyor
    if user_update.username is not None:
        user["username"] = user_update.username
    if user_update.role is not None:
        user["role"] = user_update.role  # Normal bir kullanıcı bu sayede kendini admin yapabilir!
        
    return {"status": "success", "message": "Profil güncellendi", "data": user}

# ---------------------------------------------------------
# NEGATİF TEST (MASS ASSIGNMENT FIX): GÜVENLİ GÜNCELLEME
# ---------------------------------------------------------
@app.put("/api/v1/users/{target_id}/secure")
def update_user_secure(
    target_id: int, 
    user_update: UserUpdateSecure, 
    current_user_id: str = Header(..., alias="X-Authorization")
):
    try:
        logged_in_id = int(current_user_id.replace("Bearer ", ""))
    except ValueError:
        raise HTTPException(status_code=401, detail="Geçersiz token formatı")

    if logged_in_id != target_id:
        raise HTTPException(status_code=403, detail="BOLA Engellendi: Sadece kendi profilinizi güncelleyebilirsiniz")

    if target_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı")
        
    user = USERS_DB[target_id]
    
    # YAMA: Sadece Pydantic modelinde tanımlı (izin verilen) alanlar işlenir
    if user_update.username is not None:
        user["username"] = user_update.username
        
    return {"status": "success", "message": "Profil güvenli bir şekilde güncellendi", "data": user}


# ---------------------------------------------------------
# RATE LIMITING İÇİN SAHTE VERİTABANI VE HAFIZA
# ---------------------------------------------------------
# Kullanıcıların doğru OTP (SMS Şifresi) değerleri
OTP_DB = {
    "burak@example.com": "1234"
}

# Hangi IP'nin ne zaman istek attığını tutacağımız basit sözlük
IP_REQUEST_HISTORY = {}

class OTPRequest(BaseModel):
    email: str
    otp: str

# ---------------------------------------------------------
# POZİTİF TEST: ZAFİYETLİ (RATE LIMIT OLMAYAN) ENDPOINT
# ---------------------------------------------------------
@app.post("/api/v1/auth/otp/vulnerable")
def verify_otp_vulnerable(payload: OTPRequest):
    """
    ZAFİYET: Herhangi bir hız sınırı (Rate Limit) yok. 
    Saldırgan 'otp' alanına 0000'dan 9999'a kadar otomatik script ile 
    saniyeler içinde binlerce deneme (Brute-Force) yapabilir.
    """
    correct_otp = OTP_DB.get(payload.email)
    
    if correct_otp == payload.otp:
        return {"status": "success", "message": "Giriş başarılı, token üretildi!"}
        
    raise HTTPException(status_code=401, detail="Hatalı doğrulama kodu")

# ---------------------------------------------------------
# NEGATİF TEST: GÜVENLİ (RATE LIMIT EKLENMİŞ) ENDPOINT
# ---------------------------------------------------------
@app.post("/api/v1/auth/otp/secure")
def verify_otp_secure(payload: OTPRequest, request: Request):
    """
    YAMA: İsteği atan IP adresi takip ediliyor. 1 dakika içinde 
    3'ten fazla istek atılırsa sistem 429 Too Many Requests fırlatarak kilitleniyor.
    """
    client_ip = request.client.host
    current_time = time.time()
    
    # Bu IP'nin geçmiş isteklerini al, yoksa boş liste oluştur
    history = IP_REQUEST_HISTORY.get(client_ip, [])
    
    # 60 saniyeden eski olan (zamanı geçmiş) kayıtları temizle
    history = [req_time for req_time in history if current_time - req_time < 60]
    
    # Eğer son 60 saniyede 3'ten fazla istek atılmışsa engelle
    if len(history) >= 3:
        IP_REQUEST_HISTORY[client_ip] = history # Temizlenmiş listeyi kaydet
        raise HTTPException(status_code=429, detail="Çok fazla deneme yaptınız. Lütfen 1 dakika bekleyin.")
        
    # Yeni isteğin zamanını kaydet
    history.append(current_time)
    IP_REQUEST_HISTORY[client_ip] = history

    correct_otp = OTP_DB.get(payload.email)
    
    if correct_otp == payload.otp:
        # Başarılı girişte sayacı sıfırlayabiliriz
        IP_REQUEST_HISTORY[client_ip] = []
        return {"status": "success", "message": "Giriş başarılı, token üretildi!"}
        
    raise HTTPException(status_code=401, detail="Hatalı doğrulama kodu")


# ---------------------------------------------------------
# SSRF İÇİN DTO MODELİ
# ---------------------------------------------------------
class PictureUploadRequest(BaseModel):
    image_url: str

# ---------------------------------------------------------
# POZİTİF TEST (SSRF): ZAFİYETLİ URL ÇAĞIRMA
# ---------------------------------------------------------
@app.post("/api/v1/users/{target_id}/picture/vulnerable")
def update_picture_vulnerable(target_id: int, payload: PictureUploadRequest):
    """
    ZAFİYET: Kullanıcıdan gelen URL hiçbir güvenlik veya format 
    filtresinden geçmeden doğrudan sunucu tarafından çalıştırılır.
    Saldırgan iç ağdaki servislere (localhost:8000, 169.254.x.x) istek attırabilir.
    """
    if target_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı")
        
    try:
        # Zafiyetin kalbi: URL körü körüne açılıyor
        response = urllib.request.urlopen(payload.image_url, timeout=3)
        # Testi görebilmemiz için dönen yanıtın ilk 100 karakterini alıyoruz
        content = response.read().decode('utf-8')[:100] 
        return {"status": "success", "message": "URL içeriği çekildi", "data_preview": content}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"İstek başarısız: {str(e)}")

# ---------------------------------------------------------
# NEGATİF TEST (SSRF FIX): GÜVENLİ URL ÇAĞIRMA
# ---------------------------------------------------------
@app.post("/api/v1/users/{target_id}/picture/secure")
def update_picture_secure(target_id: int, payload: PictureUploadRequest):
    """
    YAMA: URL ayrıştırılır (parse). Sadece http/https protokollerine 
    izin verilir ve iç ağ IP'leri/isimleri (localhost, 127.0.0.1 vb.) yasaklanır.
    """
    if target_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı")
        
    parsed_url = urlparse(payload.image_url)
    
    # KONTROL 1: Protokol (Sadece http ve https'e izin ver, file:// engelle)
    if parsed_url.scheme not in ["http", "https"]:
        raise HTTPException(status_code=403, detail="Sadece HTTP ve HTTPS protokollerine izin verilmektedir.")
        
    # KONTROL 2: SSRF İç Ağ Koruması (Blacklist yaklaşımı)
    forbidden_hosts = ["localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254"]
    
    if parsed_url.hostname in forbidden_hosts:
        raise HTTPException(status_code=403, detail="SSRF Koruması: İç ağa veya sunucunun kendisine istek atılamaz!")

    try:
        response = urllib.request.urlopen(payload.image_url, timeout=3)
        content = response.read().decode('utf-8')[:100]
        return {"status": "success", "message": "Güvenli URL'den içerik çekildi", "data_preview": content}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"İstek başarısız: {str(e)}")


    # ---------------------------------------------------------
# POZİTİF TEST (IMPROPER INVENTORY): ZOMBİ / GÖLGE API
# ---------------------------------------------------------
@app.get("/api/v0/export/users")
def export_users_vulnerable():
    """
    ZAFİYET: Sistem güncellenmiş (v1'e geçilmiş) ama eski 'v0' 
    endpoint'i silinmemiş. Üstelik eski versiyonda yetki kontrolü yok!
    Saldırganlar bu unutulmuş endpoint'i bularak tüm veritabanını indirebilir.
    """
    return {
        "status": "success", 
        "warning": "DEPRECATED API VERSION", 
        "data": USERS_DB
    }

# ---------------------------------------------------------
# NEGATİF TEST: GÜNCEL VE GÜVENLİ API VERSİYONU
# ---------------------------------------------------------
@app.get("/api/v1/export/users/secure")
def export_users_secure(current_user_id: str = Header(..., alias="X-Authorization")):
    """
    YAMA: Doğru ve güncel olan v1 endpoint'i. Hem yayında olan tek sürüm bu olmalı,
    hem de sadece 'admin' yetkisine sahip kişiler tüm kullanıcıları dışa aktarabilmeli.
    """
    try:
        logged_in_id = int(current_user_id.replace("Bearer ", ""))
    except ValueError:
        raise HTTPException(status_code=401, detail="Geçersiz token formatı")
        
    user = USERS_DB.get(logged_in_id)
    
    if not user or user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Dışa aktarım işlemi için Admin yetkisi gerektirir.")
        
    return {"status": "success", "data": USERS_DB}


# ---------------------------------------------------------
# POZİTİF TEST (SECURITY MISCONFIG): DETAYLI HATA İFŞASI
# ---------------------------------------------------------
@app.get("/api/v1/calc/vulnerable")
def divide_numbers_vulnerable(a: int, b: int):
    """
    ZAFİYET: Hata yönetimi (Error Handling) düzgün yapılmamış. 
    Sistem çöktüğünde veya matematiksel bir hata (örneğin sıfıra bölme) 
    oluştuğunda Python'ın ham hata izini (traceback) ve sistem detaylarını dışarıya sızdırır.
    """
    try:
        result = a / b
        return {"status": "success", "result": result}
    except Exception as e:
        # Zafiyet: Ham hata mesajı doğrudan dışarıya veriliyor
        raise HTTPException(
            status_code=500, 
            detail=f"Internal Server Error: {str(e)} | File: /app/main.py, Line: 450, DB_URI: postgresql://admin:secret@db:5432/kns"
        )

# ---------------------------------------------------------
# NEGATİF TEST: GÜVENLİ HATA YÖNETİMİ
# ---------------------------------------------------------
@app.get("/api/v1/calc/secure")
def divide_numbers_secure(a: int, b: int):
    """
    YAMA: Hatalar yakalanır, hassas sistem bilgileri dışarı sızdırılmaz. 
    Kullanıcıya sadece standart, güvenli bir hata mesajı gösterilir.
    """
    try:
        result = a / b
        return {"status": "success", "result": result}
    except Exception as e:
        # Güvenli yaklaşım: Gerçek hata sunucuda loglanır, dışarıya generic mesaj verilir
        # logger.error(f"Hata detayı: {str(e)}") 
        raise HTTPException(
            status_code=500, 
            detail="Sunucu hatası oluştu. Lütfen daha sonra tekrar deneyiniz."
        )


# ---------------------------------------------------------
# BROKEN AUTHENTICATION (JWT) İÇİN GİZLİ ANAHTAR VE TOKEN ÜRETİCİ
# ---------------------------------------------------------
SECRET_KEY = "keensafe_super_secret_key"

@app.get("/api/v1/auth/generate_token")
def generate_test_token(user_id: int, role: str = "user"):
    """
    Testleri yapabilmen için sana geçerli bir token üretir.
    """
    payload = {"user_id": user_id, "role": role}
    # Gerçekte bir son kullanma tarihi (exp) olmalı ama test için basit tutuyoruz
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    return {"token": token}

# ---------------------------------------------------------
# POZİTİF TEST (BROKEN AUTH): İMZA DOĞRULAMASI OLMAYAN ENDPOINT
# ---------------------------------------------------------
@app.get("/api/v1/auth/profile/vulnerable")
def get_profile_vulnerable(authorization: str = Header(..., alias="X-Authorization")):
    """
    ZAFİYET: Sistem token'ı çözümlüyor (decode) ancak verify_signature=False 
    kullanarak kimin imzaladığını kontrol etmiyor. 
    Saldırgan token'ın payload kısmındaki "role": "user" değerini base64 ile 
    "admin" yapıp gönderdiğinde sistem bunu geçerli sayar!
    """
    try:
        token = authorization.replace("Bearer ", "")
        # Zafiyetin kalbi: İmza doğrulaması kapalı!
        decoded_payload = jwt.decode(token, options={"verify_signature": False})
        
        if decoded_payload.get("role") == "admin":
            return {"status": "success", "message": "Hoş geldin Admin!", "data": decoded_payload}
            
        return {"status": "success", "message": "Hoş geldin Kullanıcı", "data": decoded_payload}
    except Exception as e:
        raise HTTPException(status_code=401, detail="Geçersiz token formatı")

# ---------------------------------------------------------
# NEGATİF TEST: GÜVENLİ JWT DOĞRULAMASI
# ---------------------------------------------------------
@app.get("/api/v1/auth/profile/secure")
def get_profile_secure(authorization: str = Header(..., alias="X-Authorization")):
    """
    YAMA: Token çözümlenirken SECRET_KEY ve algoritma (HS256) zorunlu tutuluyor.
    Payload (veri) değiştirilmişse imza bozulacağı için sistem anında 401 fırlatır.
    """
    try:
        token = authorization.replace("Bearer ", "")
        # Güvenli yaklaşım: Gizli anahtar ile imza doğrulaması yapılıyor
        decoded_payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        
        if decoded_payload.get("role") == "admin":
            return {"status": "success", "message": "Hoş geldin Admin!", "data": decoded_payload}
            
        return {"status": "success", "message": "Hoş geldin Kullanıcı", "data": decoded_payload}
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token süresi dolmuş")
    except jwt.InvalidTokenError:
        # İmza uyuşmazsa veya token manipüle edilmişse buraya düşer
        raise HTTPException(status_code=401, detail="Geçersiz veya manipüle edilmiş token tespit edildi!")


    # ---------------------------------------------------------
# POZİTİF TEST (LFI / PATH TRAVERSAL): ZAFİYETLİ DOSYA OKUMA
# ---------------------------------------------------------
@app.get("/api/v1/files/download/vulnerable")
def download_file_vulnerable(file_name: str):
    """
    ZAFİYET: Kullanıcıdan gelen file_name hiçbir filtrelemeden geçmeden 
    doğrudan dosya yoluna eklenir. Saldırgan '../' karakterleri 
    kullanarak üst dizinlere çıkıp sistemdeki hassas dosyaları okuyabilir.
    """
    # Senaryo gereği 'documents' isimli bir klasörden belge okuduğumuzu varsayıyoruz
    base_dir = os.path.join(os.getcwd(), "documents")
    file_path = os.path.join(base_dir, file_name)
    
    try:
        with open(file_path, "r") as f:
            content = f.read()
        return {"status": "success", "file_path": file_path, "content": content[:500]}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Dosya bulunamadı")
    except Exception as e:
        raise HTTPException(status_code=500, detail="Dosya okunamadı")



# ---------------------------------------------------------
# NEGATİF TEST: GÜVENLİ DOSYA OKUMA (PATH TRAVERSAL KORUMASI)
# ---------------------------------------------------------
@app.get("/api/v1/files/download/secure")
def download_file_secure(file_name: str):
    """
    YAMA: os.path.basename ile dizin geçiş karakterleri ('../') temizlenir.
    Ayrıca hedeflenen dosya yolunun kesinlikle izin verilen klasör içinde 
    olduğu kriptografik olmasa da mantıksal olarak doğrulanır.
    """
    base_dir = os.path.abspath(os.path.join(os.getcwd(), "documents"))
    
    # 1. KORUMA: Sadece dosya adını al (örn: ../../etc/passwd -> passwd olarak kırpılır)
    safe_file_name = os.path.basename(file_name)
    target_path = os.path.abspath(os.path.join(base_dir, safe_file_name))
    
    # 2. KORUMA: Hedef yolun hala base_dir içinde olduğundan emin ol (Symlink saldırılarına karşı)
    if not target_path.startswith(base_dir):
        raise HTTPException(status_code=403, detail="Güvenlik İhlali: Dizin dışına çıkılamaz!")
        
    try:
        with open(target_path, "r") as f:
            content = f.read()
        return {"status": "success", "file": safe_file_name, "content": content[:500]}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Dosya bulunamadı")
    except Exception:
        raise HTTPException(status_code=500, detail="Dosya okunamadı")


# ---------------------------------------------------------
# POZİTİF TEST (COMMAND INJECTION): ZAFİYETLİ KOMUT ÇALIŞTIRMA
# ---------------------------------------------------------
@app.get("/api/v1/network/ping/vulnerable")
def ping_device_vulnerable(ip_address: str):
    """
    ZAFİYET: Kullanıcı girdisi hiçbir doğrulamadan geçmeden doğrudan 
    işletim sistemi kabuğuna (shell) gönderilir. Saldırgan ';' veya '&&' 
    gibi operatörler kullanarak araya kendi komutlarını sıkıştırabilir.
    """
    try:
        # Zafiyetin kalbi: shell=True ve doğrudan string formatlama (f-string)
        command = f"ping -c 1 {ip_address}"
        
        # shell=True tehlikelidir, çünkü stringi doğrudan terminale yazar
        result = subprocess.check_output(command, shell=True, text=True, stderr=subprocess.STDOUT)
        
        return {"status": "success", "command_executed": command, "output": result}
    except subprocess.CalledProcessError as e:
        raise HTTPException(status_code=400, detail=f"Ping başarısız veya geçersiz komut: {e.output}")
    except Exception:
        raise HTTPException(status_code=500, detail="Sunucu hatası oluştu")

# ---------------------------------------------------------
# NEGATİF TEST: GÜVENLİ KOMUT ÇALIŞTIRMA
# ---------------------------------------------------------
@app.get("/api/v1/network/ping/secure")
def ping_device_secure(ip_address: str):
    """
    YAMA: Girdi katı bir şekilde (ipaddress kütüphanesi ile) doğrulanır
    ve shell=False kullanılarak argümanlar liste formunda (güvenli) verilir.
    """
    try:
        # 1. KORUMA: Girdinin gerçekten bir IPv4 veya IPv6 adresi olup olmadığını doğrula
        ip_obj = ipaddress.ip_address(ip_address)
        
        # 2. KORUMA: shell=False zorunlu! Komutu ve argümanları bir liste olarak ver.
        # Bu sayede sistem aradaki noktalı virgülleri (;) veya '&&' karakterlerini 
        # komut ayırıcı olarak değil, sadece 'ping' komutunun sıradan bir argümanı olarak görür.
        result = subprocess.check_output(
            ["ping", "-c", "1", str(ip_obj)], 
            shell=False, 
            text=True,
            stderr=subprocess.STDOUT
        )
        return {"status": "success", "output": result}
        
    except ValueError:
        # ipaddress kütüphanesi geçersiz format görürse ValueError fırlatır
        raise HTTPException(status_code=400, detail="Güvenlik İhlali: Geçersiz IP adresi formatı!")
    except subprocess.CalledProcessError:
        raise HTTPException(status_code=400, detail="Ping başarısız (Cihaz ulaşılamaz)")



    # ---------------------------------------------------------
# SQL INJECTION (SQLi)
# ---------------------------------------------------------
@app.get("/api/v1/search/users/vulnerable")
def search_users_vulnerable(username: str):
    # ZAFİYET: Girdi doğrudan SQL sorgusuna string formatlama ile ekleniyor.
    # Payload: username = "admin' OR '1'='1"
    query = f"SELECT * FROM users WHERE username = '{username}'"
    return {"status": "success", "executed_query": query, "message": "Zafiyetli sorgu çalıştırıldı"}

@app.get("/api/v1/search/users/secure")
def search_users_secure(username: str):
    # YAMA: Parametrik sorgu (Parameterized Query) kullanılarak SQLi engellenir.
    query = "SELECT * FROM users WHERE username = %s"
    return {"status": "success", "executed_query": query, "safe_parameter": username}

# ---------------------------------------------------------
# INSECURE DESERIALIZATION
# ---------------------------------------------------------
@app.post("/api/v1/data/import/vulnerable")
def import_data_vulnerable(data: ImportDataModel):
    # ZAFİYET: Güvenilmeyen kaynaktan gelen veri pickle ile deserialize ediliyor.
    try:
        decoded_data = base64.b64decode(data.payload_base64)
        unpickled_data = pickle.loads(decoded_data)
        return {"status": "success", "imported_data": str(unpickled_data)}
    except Exception as e:
        # Hata ayıklamayı kolaylaştırmak için gerçek hatayı ekrana basıyoruz
        raise HTTPException(status_code=400, detail=f"Veri işlenemedi. Hata detayı: {str(e)}")

@app.post("/api/v1/data/import/secure")
def import_data_secure(payload: dict = Body(...)):
    # YAMA: Tehlikeli pickle veya base64 yerine, FastAPI'nin 
    # güvenli ve standart JSON parse yeteneği (dict/Pydantic) kullanılır.
    return {"status": "success", "imported_data": payload}


# ---------------------------------------------------------
# BUSINESS LOGIC FLAW (NEGATİF BAKİYE)
# ---------------------------------------------------------
@app.post("/api/v1/wallet/transfer/vulnerable")
def transfer_money_vulnerable(sender_id: int, receiver_id: int, amount: float):
    # ZAFİYET: Miktarın sıfırdan büyük olup olmadığı (negatif değer) kontrol edilmiyor.
    return {"status": "success", "message": f"{sender_id} nolu hesaptan {receiver_id} nolu hesaba {amount} birim transfer edildi."}

@app.post("/api/v1/wallet/transfer/secure")
def transfer_money_secure(sender_id: int, receiver_id: int, amount: float):
    # YAMA: İş mantığı kuralları katı bir şekilde doğrulanır.
    if amount <= 0:
        raise HTTPException(status_code=400, detail="Transfer miktarı sıfırdan büyük olmalıdır.")
    return {"status": "success", "message": f"{sender_id} nolu hesaptan {receiver_id} nolu hesaba {amount} birim transfer edildi."}

# ---------------------------------------------------------
# OPEN REDIRECT
# ---------------------------------------------------------
@app.get("/api/v1/auth/redirect/vulnerable")
def redirect_vulnerable(target_url: str):
    # ZAFİYET: target_url hiçbir kontrolden geçmeden doğrudan yönlendirme için kullanılıyor.
    return RedirectResponse(url=target_url)

@app.get("/api/v1/auth/redirect/secure")
def redirect_secure(target_url: str):
    # YAMA: Yönlendirilecek URL'nin sadece kendi alan adımızda olduğu doğrulanır.
    allowed_domains = ["https://keensafe.com", "http://localhost:8000"]
    if not any(target_url.startswith(domain) for domain in allowed_domains):
        raise HTTPException(status_code=403, detail="Güvenlik İhlali: Sadece izin verilen alan adlarına yönlendirme yapılabilir.")
    return RedirectResponse(url=target_url)

# ---------------------------------------------------------
# REGEX DENIAL OF SERVICE (ReDoS)
# ---------------------------------------------------------
@app.post("/api/v1/regex/validate/vulnerable")
def validate_text_vulnerable(text: str):
    # ZAFİYET: Aşırı karmaşık ve backtracking'e açık bir Regex kullanılıyor.
    # Payload olarak çok uzun bir 'a' dizisi ve sonuna '!' gönderilirse sunucu kilitlenir.
    vulnerable_pattern = re.compile(r"^(a+)+$")
    if vulnerable_pattern.match(text):
        return {"status": "success", "message": "Metin geçerli"}
    return {"status": "error", "message": "Metin geçersiz"}

@app.post("/api/v1/regex/validate/secure")
def validate_text_secure(text: str):
    # YAMA: Girdi uzunluğu sınırlandırılır ve basit Regex yapıları kullanılır.
    if len(text) > 50:
        raise HTTPException(status_code=400, detail="Girdi çok uzun.")
    
    safe_pattern = re.compile(r"^a+$")
    if safe_pattern.match(text):
        return {"status": "success", "message": "Metin geçerli"}
    return {"status": "error", "message": "Metin geçersiz"}


# ---------------------------------------------------------
# 16. SERVER-SIDE TEMPLATE INJECTION (SSTI)
# ---------------------------------------------------------
@app.get("/api/v1/template/render/vulnerable")
def render_template_vulnerable(name: str):
    # ZAFİYET: Kullanıcı girdisi doğrudan şablon string'ine Python f-string ile ekleniyor.
    # Payload: name="{{ 7*7 }}"
    template_string = f"Hello {name}"
    rendered = Template(template_string).render()
    return {"status": "success", "rendered_output": rendered}

@app.get("/api/v1/template/render/secure")
def render_template_secure(name: str):
    # YAMA: Kullanıcı girdisi şablon kodunun içine doğrudan yazılmaz,
    # güvenli bir context (bağlam) değişkeni olarak şablona aktarılır.
    template_string = "Hello {{ username }}"
    rendered = Template(template_string).render(username=name)
    return {"status": "success", "rendered_output": rendered}

# Basit bir bellek içi kupon durumu (Simülasyon için)
coupon_db = {"DISCOUNT2026": {"used": False, "amount": 100}}

# ---------------------------------------------------------
# 2. RACE CONDITION (YARIŞ DURUMU)
# ---------------------------------------------------------
@app.post("/api/v1/coupon/use/vulnerable")
async def use_coupon_vulnerable(coupon_code: str):
    # ZAFİYET: Durum kontrolü (if used) ile veritabanı güncellemesi 
    # arasında atomik (kilitli) bir yapı yok. Aynı anda iki istek gelirse ikisi de onay alabilir.
    coupon = coupon_db.get(coupon_code)
    if not coupon:
        raise HTTPException(status_code=404, detail="Kupon bulunamadı")
    
    if coupon["used"]:
        raise HTTPException(status_code=400, detail="Bu kupon zaten kullanılmış.")
    
    # Sunucu tarafında yapay bir gecikme (race window yaratmak için)
    await asyncio.sleep(0.1)
    
    # Durumu güncelle
    coupon["used"] = True
    return {"status": "success", "message": "Kupon başarıyla uygulandı", "discount": coupon["amount"]}

# Güvenli versiyon için kilitleme (Lock) mekanizması
import threading
coupon_lock = threading.Lock()

@app.post("/api/v1/coupon/use/secure")
def use_coupon_secure(coupon_code: str):
    # YAMA: Thread Lock (Kilit) kullanılarak eşzamanlı isteklerin 
    # aynı anda bu bloğa girmesi engellenir ve sıralı çalıştırılır.
    with coupon_lock:
        coupon = coupon_db.get(coupon_code)
        if not coupon:
            raise HTTPException(status_code=404, detail="Kupon bulunamadı")
        
        if coupon["used"]:
            raise HTTPException(status_code=400, detail="Bu kupon zaten kullanılmış.")
        
        coupon["used"] = True
        return {"status": "success", "message": "Kupon başarıyla uygulandı", "discount": coupon["amount"]}


# ---------------------------------------------------------
# 3. HTTP PARAMETER POLLUTION (HPP)
# ---------------------------------------------------------
@app.get("/api/v1/finance/balance/vulnerable")
def get_balance_vulnerable(user_id: str):
    # ZAFİYET: FastAPI/Starlette query parametresinde birden fazla aynı isimde 
    # değer gelirse list alabilir veya sonuncusunu alabilir. Girdi doğrulanmıyor.
    # Payload: /api/v1/finance/balance/vulnerable?user_id=1&user_id=2
    return {"status": "success", "queried_user": user_id, "balance": 1000}

@app.get("/api/v1/finance/balance/secure")
def get_balance_secure(user_id: str):
    # YAMA: Parametrenin tekil olduğu doğrulanır ve tip/format kontrolü yapılır.
    if not user_id.isdigit():
        raise HTTPException(status_code=400, detail="Geçersiz kullanıcı kimliği.")
    return {"status": "success", "queried_user": user_id, "balance": 1000}


# ---------------------------------------------------------
# 4. CSV INJECTION (FORMULA INJECTION)
# ---------------------------------------------------------
@app.get("/api/v1/export/csv/vulnerable", response_class=PlainTextResponse)
def export_csv_vulnerable(username: str = "john_doe"):
    # ZAFİYET: Girdi, başındaki tehlikeli karakterler kontrol edilmeden doğrudan CSV'ye yazılıyor.
    # Payload: ?username==HYPERLINK("http://evil.com","Click")
    csv_data = f"Username,Role,Status\n{username},User,Active"
    return csv_data

@app.get("/api/v1/export/csv/secure", response_class=PlainTextResponse)
def export_csv_secure(username: str = "john_doe"):
    # YAMA: =, +, -, @ gibi formül başlatıcı karakterlerle başlayan girdiler
    # tek tırnak (') eklenerek etkisiz hale getirilir veya temizlenir.
    dangerous_chars = ('=', '+', '-', '@')
    sanitized_username = username
    if username.startswith(dangerous_chars):
        sanitized_username = "'" + username
        
    csv_data = f"Username,Role,Status\n{sanitized_username},User,Active"
    return csv_data


# ---------------------------------------------------------
# 5. CORS MISCONFIGURATION
# ---------------------------------------------------------
@app.get("/api/v1/user/private-data/vulnerable")
def get_private_data_vulnerable():
    # ZAFİYET: Wildcard (*) kullanarak her dış kaynağın hassas verilere 
    # tarayıcı üzerinden erişmesine izin verilir.
    return JSONResponse(
        content={"status": "success", "secret_data": "Gizli API Anahtari: KEEAT-99887766"},
        headers={"Access-Control-Allow-Origin": "*"}
    )

@app.get("/api/v1/user/private-data/secure")
def get_private_data_secure(origin: str = Header(None)):
    # YAMA: Sadece güvenilir ve onaylanmış alan adlarına (whitelist) izin verilir.
    allowed_origins = ["https://keensafe.com", "http://localhost:8000"]
    response_origin = origin if origin in allowed_origins else "https://keensafe.com"
    
    return JSONResponse(
        content={"status": "success", "secret_data": "Gizli API Anahtari: KEEAT-99887766"},
        headers={"Access-Control-Allow-Origin": response_origin}
    )


# ---------------------------------------------------------
# 6. HOST HEADER INJECTION
# ---------------------------------------------------------
@app.get("/api/v1/auth/reset-password/vulnerable")
def request_password_reset_vulnerable(request: Request, email: str):
    # ZAFİYET: HTTP isteğinden gelen Host başlığı hiçbir doğrulama yapılmadan 
    # sıfırlama linki oluşturmak için doğrudan kullanılıyor.
    # Payload testi için curl ile 'Host: evil.com' başlığı gönderilebilir.
    host = request.headers.get("host", "localhost:8000")
    reset_link = f"https://{host}/reset?token=xyz123"
    
    return {
        "status": "success",
        "message": f"Sıfırlama bağlantısı {email} adresine gönderildi.",
        "generated_link": reset_link
    }

@app.get("/api/v1/auth/reset-password/secure")
def request_password_reset_secure(request: Request, email: str):
    # YAMA: Host başlığı yerine güvenilir, sabit bir sunucu domain tanımı kullanılır
    # veya gelen Host başlığı katı bir beyaz listeden (whitelist) geçirilir.
    trusted_host = "keensafe.com"
    
    # İsteğe bağlı olarak dinamik alınacaksa bile beyaz liste kontrolü şarttır:
    incoming_host = request.headers.get("host", "")
    allowed_hosts = ["keensafe.com", "localhost:8000", "127.0.0.1:8000"]
    
    if incoming_host in allowed_hosts:
        trusted_host = incoming_host

    reset_link = f"https://{trusted_host}/reset?token=xyz123"
    
    return {
        "status": "success",
        "message": f"Sıfırlama bağlantısı {email} adresine gönderildi.",
        "generated_link": reset_link
    }


UPLOAD_DIR = os.getenv("UPLOAD_DIR", os.path.join(tempfile.gettempdir(), "keensafe-uploads"))
os.makedirs(UPLOAD_DIR, exist_ok=True)

# ---------------------------------------------------------
# 7. UNRESTRICTED FILE UPLOAD
# ---------------------------------------------------------
@app.post("/api/v1/files/upload/vulnerable")
async def upload_file_vulnerable(file: UploadFile = File(...)):
    # ZAFİYET: Dosya uzantısı ve içerik türü kontrol edilmeden doğrudan kaydediliyor.
    # Saldırgan herhangi bir uzantıya sahip zararlı bir dosya yükleyebilir.
    file_path = os.path.join(UPLOAD_DIR, file.filename)
    with open(file_path, "wb") as buffer:
        content = await file.read()
        buffer.write(content)
    return {"status": "success", "filename": file.filename, "message": "Dosya yüklendi."}

@app.post("/api/v1/files/upload/secure")
async def upload_file_secure(file: UploadFile = File(...)):
    # YAMA: Dosya uzantısı katı bir beyaz liste (whitelist) ile kontrol edilir.
    allowed_extensions = {".png", ".jpg", ".jpeg", ".pdf"}
    file_ext = os.path.splitext(file.filename)[1].lower()
    
    if file_ext not in allowed_extensions:
        raise HTTPException(status_code=400, detail="Geçersiz dosya uzantısı.")
        
    file_path = os.path.join(UPLOAD_DIR, f"safe_upload{file_ext}")
    with open(file_path, "wb") as buffer:
        content = await file.read()
        buffer.write(content)
    return {"status": "success", "message": "Dosya güvenli bir şekilde yüklendi."}


SECRET_KEY = "super-secret-key-keensafe"

# ---------------------------------------------------------
# 8. JWT ALGORITHM CONFUSION (NONE ALGORITHM)
# ---------------------------------------------------------
@app.post("/api/v1/auth/verify/vulnerable")
def verify_token_vulnerable(token: str):
    # ZAFİYET: Algoritma kısıtlaması yapılmıyor veya options ile 'none' algoritmalar kabul ediliyor.
    try:
        # Uyarı: PyJWT güncel sürümlerde 'none' algoritmasını varsayılan olarak reddeder,
        # ancak zafiyet simülasyonu için algorithms filtresi gevşek tutulmuştur veya devre dışıdır.
        payload = jwt.decode(token, options={"verify_signature": False})
        return {"status": "success", "decoded_payload": payload}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Token doğrulanamadı: {str(e)}")

@app.post("/api/v1/auth/verify/secure")
def verify_token_secure(token: str):
    # YAMA: Algoritma katı bir şekilde belirtilir (örn: sadece HS256) ve imza doğrulaması zorunlu tutulur.
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return {"status": "success", "decoded_payload": payload}
    except jwt.PyJWTError as e:
        raise HTTPException(status_code=401, detail="Geçersiz imza veya token.")



    # ---------------------------------------------------------
# 9. INSECURE RANDOMNESS
# ---------------------------------------------------------
@app.get("/api/v1/token/generate/vulnerable")
def generate_token_vulnerable():
    # ZAFIYET: Kriptografik olmayan, tahmin edilebilir 'random' kutuphanesi kullaniliyor.
    token_value = random.randint(100000, 999999)
    return {"status": "success", "vulnerable_token": str(token_value)}

@app.get("/api/v1/token/generate/secure")
def generate_token_secure():
    # YAMA: Kriptografik olarak guvenli 'secrets' kutuphanesi kullanilir.
    secure_token = secrets.token_hex(16)
    return {"status": "success", "secure_token": secure_token}


# ---------------------------------------------------------
# 10. XML EXTERNAL ENTITY (XXE) INJECTION
# ---------------------------------------------------------
@app.post("/api/v1/xml/parse/vulnerable")
async def parse_xml_vulnerable(xml_data: str = Body(..., media_type="application/xml")):
    # ZAFİYET: Gelen XML verisi standart kütüphane ile doğrudan ayrıştırılıyor.
    try:
        root = ET.fromstring(xml_data)
        parsed_data = {child.tag: child.text for child in root}
        return {"status": "success", "data": parsed_data}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"XML parse hatası: {str(e)}")

@app.post("/api/v1/xml/parse/secure")
async def parse_xml_secure(data: dict = Body(...)):
    # YAMA: Modern ve güvenli API'lerde XML yerine katı doğrulamalı JSON formatı kabul edilir.
    try:
        return {"status": "success", "message": "Güvenli JSON verisi işlendi", "data": data}
    except Exception:
        raise HTTPException(status_code=400, detail="Geçersiz format. Sistem sadece güvenli JSON kabul eder.")



# HTTP METHOD CONFUSION
# ---------------------------------------------------------
@app.api_route("/api/v1/admin/action/vulnerable", methods=["GET", "POST", "PUT", "DELETE"])
def admin_action_vulnerable(request: Request):
    # ZAFIYET: Endpoint tum HTTP metodlarini kabul ediyor ve metoda ozel yetki dogrulamasi yapilmiyor.
    return {
        "status": "success", 
        "method_used": request.method, 
        "message": "Kritik admin islemi herhangi bir HTTP metodu ile tetiklendi."
    }

@app.get("/api/v1/admin/action/secure")
def admin_action_secure():
    # YAMA: Endpoint yalnizca spesifik olarak `@app.get` ile sinirlandirilmistir.
    # Farkli metotlarla gelen istekler FastAPI tarafindan otomatik olarak engellenir (405 Method Not Allowed).
    return {
        "status": "success", 
        "message": "Guvenli admin islemi yalnızca GET metodu ile gerceklesti."
    }


# ---------------------------------------------------------
# IP SPOOFING VIA HEADERS (X-FORWARDED-FOR)
# ---------------------------------------------------------
@app.get("/api/v1/geo/access/vulnerable")
def check_geo_access_vulnerable(request: Request):
    # ZAFIYET: Istemci IP adresi dogrudan X-Forwarded-For basligindan okunuyor ve dogrulanmıyor.
    client_ip = request.headers.get("x-forwarded-for", "127.0.0.1")
    
    # Ornegin yasakli bir IP bolgesi simulasyonu
    if client_ip.startswith("192.168.100."):
        raise HTTPException(status_code=403, detail="Bu bolgeden erisim yasaktir.")
        
    return {
        "status": "success",
        "detected_ip": client_ip,
        "message": "Erisim basarili (zafiyetli kontrol)."
    }

@app.get("/api/v1/geo/access/secure")
def check_geo_access_secure(request: Request):
    # YAMA: Guvenli mimarilerde proxy arkasinda degilse dogrudan baglanti IP'si (request.client.host) kullanilir.
    # Eger guvenilir bir reverse proxy (Nginx vb.) varsa, proxy yapilandirmasi dogru yapilmali ve header'lar guvenilir kaynaklardan alinmalidir.
    client_ip = request.client.host if request.client else "127.0.0.1"
    
    return {
        "status": "success",
        "detected_ip": client_ip,
        "message": "Gercek baglanti IP adresi guvenli sekilde dogrulandi."
    }


# ---------------------------------------------------------
# WEAK PASSWORD HASHING
# ---------------------------------------------------------
@app.post("/api/v1/auth/register/vulnerable")
def register_user_vulnerable(username: str = Body(...), password: str = Body(...)):
    # ZAFİYET: Parola veritabanında düz metin (plaintext) olarak saklanıyor.
    # Gerçek senaryoda bu değer veritabanına doğrudan şifresiz yazılır.
    return {
        "status": "success", 
        "username": username, 
        "stored_password": password, 
        "warning": "Zafiyet: Parola düz metin olarak saklandı."
    }

@app.post("/api/v1/auth/register/secure")
def register_user_secure(username: str = Body(...), password: str = Body(...)):
    # YAMA: Parola, güvenli ve tuzlanmış (salted) bir key derivation fonksiyonu ile hashlenir.
    salt = os.urandom(16)
    # DÜZELTME: 100,000 yerine aradaki virgül kaldırılarak 100000 yapıldı.
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    
    return {
        "status": "success", 
        "username": username, 
        "message": "Parola güvenli bir şekilde tuzlanarak ve hashlenerek saklandı."
    }

# ---------------------------------------------------------
# CROSS-SITE REQUEST FORGERY (CSRF)
# ---------------------------------------------------------
@app.post("/api/v1/user/update-email/vulnerable")
def update_email_vulnerable(payload: EmailUpdateRequest, request: Request, session_cookie: str = Header(None)):
    # Oturum bilgisi ister çerezden, ister header'dan (Swagger UI uyumlu) güvenli şekilde okunur
    token = request.cookies.get("session_cookie") or session_cookie or request.headers.get("x-session-cookie")
    if not token:
        raise HTTPException(status_code=401, detail="Oturum açılmamış.")
    return {
        "status": "success",
        "new_email": payload.new_email,
        "message": "E-posta başarıyla güncellendi (CSRF koruması yok)."
    }

@app.post("/api/v1/user/update-email/secure")
def update_email_secure(payload: SecureEmailUpdateRequest, request: Request, session_cookie: str = Header(None)):
    token = request.cookies.get("session_cookie") or session_cookie or request.headers.get("x-session-cookie")
    if not token:
        raise HTTPException(status_code=401, detail="Oturum açılmamış.")
    
    if payload.csrf_token != "secure-anti-csrf-token-xyz":
        raise HTTPException(status_code=403, detail="Geçersiz veya eksik CSRF token.")
        
    return {
        "status": "success",
        "new_email": payload.new_email,
        "message": "E-posta güvenli bir şekilde güncellendi."
    }


# ---------------------------------------------------------
# 5. JWT WEAK SECRET
# ---------------------------------------------------------
@app.post("/api/v1/jwt/token/generate-weak")
def generate_weak_token(username: str = Body(...), role: str = Body(...)):
    # Test için zayıf anahtarla token üreten yardımcı endpoint
    payload = {"username": username, "role": role}
    token = jwt.encode(payload, WEAK_SECRET, algorithm="HS256")
    return {"token": token}

@app.post("/api/v1/jwt/token/generate-weak")
def generate_weak_token(username: str = Body(...), role: str = Body(...)):
    payload = {"username": username, "role": role}
    token = jwt.encode(payload, WEAK_SECRET, algorithm="HS256")
    return {"token": token}

@app.get("/api/v1/jwt/verify/vulnerable")
def verify_jwt_weak_vulnerable(request: Request):
    # Header'ı büyük/küçük harf duyarlılığı olmadan güvenli bir şekilde yakalıyoruz
    auth_header = request.headers.get("authorization") or request.headers.get("Authorization")
    
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token bulunamadı.")
    
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, WEAK_SECRET, algorithms=["HS256"])
        return {"status": "success", "data": payload, "message": "Zayıf anahtarla imzalanmış token doğrulandı."}
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Token doğrulama hatası: {str(e)}")

@app.get("/api/v1/jwt/verify/secure")
def verify_jwt_weak_secure(request: Request):
    auth_header = request.headers.get("authorization") or request.headers.get("Authorization")
    
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token bulunamadı.")
    
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, SECURE_SECRET, algorithms=["HS256"])
        return {"status": "success", "data": payload, "message": "Güvenli token başarıyla doğrulandı."}
    except Exception as e:
        raise HTTPException(status_code=401, detail="Geçersiz token veya imza.")


@app.put("/api/v1/user/profile/vulnerable")
def update_profile_vulnerable(payload: UserUpdatePayload):
    # ZAFİYET: Gelen tüm veriler (role ve is_admin dahil) filtrelenmeden doğrudan kabul ediliyor.
    return {
        "status": "success",
        "updated_data": payload.dict(),
        "warning": "Zafiyet: İstekten gelen tüm alanlar kabul edildi, yetki yükseltilebilir."
    }

@app.put("/api/v1/user/profile/secure")
def update_profile_secure(payload: UserUpdatePayload):
    # YAMA: Hassas alanlar (role, is_admin) kullanıcıdan gelen girdiden izole edilir,
    # sadece izin verilen güvenli alanlar güncellenir.
    safe_data = {
        "username": payload.username,
        "email": payload.email,
        "role": "user",       # Rol değiştirme isteği yok sayılır, sabit tutulur
        "is_admin": False     # Admin yetkisi dışarıdan atanamaz
    }
    return {
        "status": "success",
        "updated_data": safe_data,
        "message": "Profil güvenli bir şekilde güncellendi, hassas alanlar filtrelendi."
    }


# ---------------------------------------------------------
# 7. JWT KEY CONFUSION (RS256 TO HS256)
# ---------------------------------------------------------
@app.post("/api/v1/jwt/confusion/verify/vulnerable")
def jwt_confusion_vulnerable(payload: TokenRequest):
    try:
        # ZAFIYET: Algoritma listesinde HS256 ve RS256 bir arada kabul ediliyor 
        # ve acik anahtar simetrik olarak dogrulamada kullanilabiliyor.
        payload_data = jwt.decode(payload.token, SIMULATED_PUBLIC_KEY, algorithms=["HS256", "RS256"])
        return {
            "status": "success", 
            "data": payload_data, 
            "message": "Key confusion zafiyeti ile token dogrulandi."
        }
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Dogrulama hatasi: {str(e)}")

@app.post("/api/v1/jwt/confusion/verify/secure")
def jwt_confusion_secure(payload: TokenRequest):
    try:
        # YAMA: Gelen token'in algoritmasi kati bir sekilde kontrol edilir 
        # ve algoritmalar birbirine karistirilmaz.
        header = jwt.get_unverified_header(payload.token)
        if header.get("alg") != "RS256":
            raise HTTPException(status_code=400, detail="Desteklenmeyen veya guvensiz imza algoritmasi.")
            
        payload_data = jwt.decode(payload.token, SIMULATED_PUBLIC_KEY, algorithms=["RS256"])
        return {
            "status": "success", 
            "data": payload_data, 
            "message": "Guvenli imza algoritmasi dogrulandi."
        }
    except Exception as e:
        raise HTTPException(status_code=401, detail="Gecersiz imza veya token.")

#Broken Object Property Level Authorization (BOPLA - Hassas Alan İfşası)
#---------------------------------------------------------
@app.get("/api/v1/bopla/user/{user_id}/vulnerable")
def bopla_vulnerable(user_id: int):
    user = SAMPLE_USERS.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı.")
    return user.dict()

@app.get("/api/v1/bopla/user/{user_id}/secure")
def bopla_secure(user_id: int):
    user = SAMPLE_USERS.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı.")
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email
    }

#Missing Security Headers (API Yanlış Yapılandırması)
#---------------------------------------------------------

@app.get("/api/v1/headers/check/vulnerable")
def headers_vulnerable():
    return JSONResponse(content={"status": "ok", "mode": "vulnerable"})

@app.get("/api/v1/headers/check/secure")
def headers_secure():
    response = JSONResponse(content={"status": "ok", "mode": "secure"})
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response

#Insufficient Audit Logging (Yetersiz Denetim Kaydı)
#---------------------------------------------------------
@app.post("/api/v1/audit/settings/vulnerable")
def update_settings_vulnerable(cfg: ConfigUpdate):
    return {"updated": True, "maintenance_mode": cfg.maintenance_mode}

@app.post("/api/v1/audit/settings/secure")
def update_settings_secure(cfg: ConfigUpdate, x_actor: str = "unknown"):
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": x_actor,
        "action": "UPDATE_MAINTENANCE_MODE",
        "value": cfg.maintenance_mode
    }
    AUDIT_LOGS.append(entry)
    return {"updated": True, "audit_recorded": True, "maintenance_mode": cfg.maintenance_mode}

#Unauthenticated Debug / Diagnostic Endpoint
#---------------------------------------------------------

@app.get("/api/v1/debug/env/vulnerable")
def debug_env_vulnerable():
    return {
        "app_env": os.getenv("APP_ENV", "dev"),
        "debug": True,
        "exposed_keys": list(os.environ.keys())[:10]
    }

@app.get("/api/v1/debug/env/secure")
def debug_env_secure(x_admin_key: str = ""):
    expected_key = os.getenv("ADMIN_DIAG_KEY", "")
    if not expected_key or x_admin_key != expected_key:
        raise HTTPException(status_code=403, detail="Yetkisiz erişim.")
    return {
        "app_env": os.getenv("APP_ENV", "prod"),
        "debug": False
    }

#JWT Key Confusion (RS256 to HS256)
#---------------------------------------------------------

@app.post("/api/v1/auth/key-confusion/vulnerable")
def jwt_key_confusion_vulnerable(payload: TokenVerifyPayload):
    try:
        # ZAFİYET: Algoritma kısıtlaması esnetilerek public key simülasyonu HMAC anahtarı gibi kullanılıyor
        header = jwt.get_unverified_header(payload.token)
        alg = header.get("alg", "HS256")
        decoded = jwt.decode(payload.token, key=PUBLIC_KEY_SIM, algorithms=[alg])
        return {"status": "success", "decoded": decoded, "warning": "Zafiyet: Key confusion kontrolü yok."}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Token doğrulanamadı: {str(e)}")

@app.post("/api/v1/auth/key-confusion/secure")
def jwt_key_confusion_secure(payload: TokenVerifyPayload):
    try:
        header = jwt.get_unverified_header(payload.token)
        # YAMA: Yalnızca beklenen sabit algoritmaya (örneğin HS256) izin verilir
        if header.get("alg") != "HS256":
            raise HTTPException(status_code=401, detail="Desteklenmeyen veya geçersiz JWT algoritması.")
        decoded = jwt.decode(payload.token, key=PUBLIC_KEY_SIM, algorithms=["HS256"])
        return {"status": "success", "decoded": decoded, "message": "Token güvenli şekilde doğrulandı."}
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="Geçersiz token.")
    

#GraphQL Introspection & Query Depth Bypass
#---------------------------------------------------------
@app.post("/api/v1/graphql/query/vulnerable")
def graphql_vulnerable(payload: GraphQLQuery):
    # ZAFİYET: __schema / __type introspection ve derinlik kontrolü yapılmıyor
    return {
        "data": {
            "received_query": payload.query,
            "schema_hint": ["User", "Account", "InternalSecret"]
        },
        "warning": "Zafiyet: Introspection ve sorgu derinliği sınırı yok."
    }

@app.post("/api/v1/graphql/query/secure")
def graphql_secure(payload: GraphQLQuery):
    q_lower = payload.query.lower()
    if "__schema" in q_lower or "__type" in q_lower:
        raise HTTPException(status_code=403, detail="Introspection sorguları devre dışı bırakılmıştır.")
    # YAMA: İç içe süslü parantez sayısı ile basit sorgu derinliği sınırı
    depth = payload.query.count("{")
    if depth > 3:
        raise HTTPException(status_code=400, detail="Sorgu derinliği izin verilen sınırı (3) aşıyor.")
    return {
        "data": {"received_query": payload.query},
        "message": "GraphQL sorgusu derinlik ve güvenlik kontrolünden geçti."
    }

#WebSocket Unauthenticated Broadcast / Origin Bypass
#---------------------------------------------------------

@app.post("/api/v1/ws/events/vulnerable")
def ws_events_vulnerable_sim(payload: WSConnectSimulation):
    # ZAFİYET: Origin ve token kontrolü olmadan yayın/mesaj akışı kabul ediliyor
    return {
        "status": "connected_and_broadcast",
        "origin_received": payload.origin,
        "broadcast_payload": f"[VULN_BROADCAST] {payload.message}",
        "warning": "Zafiyet: Kimlik ve Origin doğrulaması yapılmadan bağlantı kabul edildi."
    }

@app.post("/api/v1/ws/events/secure")
def ws_events_secure_sim(
    payload: WSConnectSimulation,
    authorization: Optional[str] = Header(default=None)
):
    allowed_origins = {"http://localhost:3000", "https://app.keensafe.local"}

    # YAMA: İzinli Origin ve Bearer token doğrulaması
    if payload.origin not in allowed_origins:
        raise HTTPException(status_code=403, detail="İzin verilmeyen Origin.")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Geçerli Bearer token gerekli.")

    return {
        "status": "connected_and_ack",
        "origin": payload.origin,
        "ack_payload": f"[SECURE_ACK] {payload.message}",
        "message": "Origin ve token doğrulaması başarılı."
    }

#OAuth 2.0 Missing PKCE (code_challenge)
#--------------------------------------------------------- 
@app.post("/api/v1/oauth/token/vulnerable")
def oauth_token_vulnerable(req: OAuthExchangeRequest):
    # ZAFİYET: code_verifier doğrulaması yapılmadan access token üretiliyor
    return {
        "access_token": f"vuln_access_token_for_{req.code}",
        "token_type": "Bearer",
        "warning": "Zafiyet: PKCE doğrulaması eksik."
    }

@app.post("/api/v1/oauth/token/secure")
def oauth_token_secure(req: OAuthExchangeRequest):
    if not req.code_verifier or not req.expected_challenge:
        raise HTTPException(status_code=400, detail="PKCE için code_verifier ve expected_challenge zorunludur.")

    computed_challenge = hashlib.sha256(req.code_verifier.encode()).hexdigest()
    # YAMA: code_verifier SHA-256 özeti beklenen challenge ile eşleşmelidir
    if computed_challenge != req.expected_challenge:
        raise HTTPException(status_code=401, detail="PKCE doğrulaması başarısız.")

    return {
        "access_token": f"sec_access_token_for_{req.code}",
        "token_type": "Bearer",
        "message": "PKCE doğrulandı."
    }


#Sensitive Data Leakage in Logs (Insecure Logging)
#---------------------------------------------------------
@app.post("/api/v1/logging/session/vulnerable")
def logging_vulnerable(payload: LoginAuditPayload):
    # ZAFİYET: Parola ve API anahtarı düz metin olarak loga yazılıyor
    log_line = f"LOGIN username={payload.username} password={payload.password} api_key={payload.api_key}"
    INSECURE_APP_LOGS.append(log_line)
    return {"status": "logged", "log_entry": log_line, "warning": "Zafiyet: Loglarda hassas veri maskelenmedi."}

@app.post("/api/v1/logging/session/secure")
def logging_secure(payload: LoginAuditPayload):
    # YAMA: Hassas alanlar loglanmadan önce maskelenir
    masked_key = f"{payload.api_key[:4]}***" if len(payload.api_key) >= 4 else "***"
    log_line = f"LOGIN username={payload.username} password=*** api_key={masked_key}"
    SECURE_APP_LOGS.append(log_line)
    return {"status": "logged", "log_entry": log_line, "message": "Hassas alanlar maskelenerek kaydedildi."}


# Additional API security lab scenarios
# ---------------------------------------------------------

class NestedSettingsUpdate(BaseModel):
    settings: dict[str, Any]


class BatchUsersRequest(BaseModel):
    user_ids: list[int]


class EmailAddressRequest(BaseModel):
    email: str


NESTED_SETTINGS_DEFAULTS = {
    1: {
        "profile": {"display_name": "admin", "theme": "dark"},
        "security": {"role": "admin", "is_admin": True},
    },
    2: {
        "profile": {"display_name": "burak", "theme": "light"},
        "security": {"role": "user", "is_admin": False},
    },
}
NESTED_SETTINGS_DB = copy.deepcopy(NESTED_SETTINGS_DEFAULTS)
REGISTERED_EMAILS = {"admin@keensafe.local", "burak@keensafe.local"}
WEBHOOK_HMAC_SECRET = "keensafe-demo-webhook-secret"


def _deep_merge(target: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
    """Recursively apply a nested mapping to a target mapping."""
    for key, value in update.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _deep_merge(target[key], value)
        else:
            target[key] = value
    return target


def _parse_demo_user_id(authorization: str) -> int:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Geçersiz token formatı")
    try:
        user_id = int(authorization[len("Bearer "):])
    except ValueError:
        raise HTTPException(status_code=401, detail="Geçersiz token formatı")
    if user_id not in USERS_DB:
        raise HTTPException(status_code=401, detail="Kullanıcı bulunamadı")
    return user_id


@app.patch("/api/v1/users/{target_id}/settings/vulnerable")
def nested_settings_vulnerable(target_id: int, payload: NestedSettingsUpdate):
    """Vulnerable deep merge: client-controlled nested security keys are overwritten."""
    if target_id not in NESTED_SETTINGS_DB:
        raise HTTPException(status_code=404, detail="Kullanıcı ayarları bulunamadı")
    _deep_merge(NESTED_SETTINGS_DB[target_id], payload.settings)
    return {
        "status": "updated",
        "settings": copy.deepcopy(NESTED_SETTINGS_DB[target_id]),
        "warning": "Zafiyet: İç içe güvenlik alanları da birleştirildi.",
    }


@app.patch("/api/v1/users/{target_id}/settings/secure")
def nested_settings_secure(target_id: int, payload: NestedSettingsUpdate):
    """Secure deep merge: only explicitly permitted profile fields are applied."""
    if target_id not in NESTED_SETTINGS_DB:
        raise HTTPException(status_code=404, detail="Kullanıcı ayarları bulunamadı")
    settings = payload.settings
    profile = settings.get("profile", {})
    if not isinstance(profile, dict):
        raise HTTPException(status_code=422, detail="profile bir nesne olmalıdır")

    permitted_profile = {
        key: profile[key]
        for key in ("display_name", "theme")
        if key in profile
    }
    _deep_merge(NESTED_SETTINGS_DB[target_id]["profile"], permitted_profile)
    return {
        "status": "updated",
        "settings": copy.deepcopy(NESTED_SETTINGS_DB[target_id]),
        "message": "Yalnızca izin verilen profil alanları güncellendi.",
    }


@app.post("/api/v1/batch/users/vulnerable")
def batch_users_vulnerable(
    payload: BatchUsersRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
):
    """Authenticates the caller but does not check ownership of requested user IDs."""
    _parse_demo_user_id(x_authorization)
    missing_ids = [user_id for user_id in payload.user_ids if user_id not in USERS_DB]
    if missing_ids:
        raise HTTPException(status_code=404, detail="Bir veya daha fazla kullanıcı bulunamadı")
    return {
        "status": "success",
        "users": [USERS_DB[user_id] for user_id in payload.user_ids],
        "warning": "Zafiyet: Batch içindeki nesneler için sahiplik kontrolü yok.",
    }


@app.post("/api/v1/batch/users/secure")
def batch_users_secure(
    payload: BatchUsersRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
):
    caller_id = _parse_demo_user_id(x_authorization)
    if any(user_id != caller_id for user_id in payload.user_ids):
        raise HTTPException(status_code=403, detail="Batch içindeki bir veya daha fazla nesneye erişim yok")
    return {
        "status": "success",
        "users": [
            {
                "id": user_id,
                "username": USERS_DB[user_id]["username"],
                "role": USERS_DB[user_id]["role"],
            }
            for user_id in payload.user_ids
        ],
    }


@app.post("/api/v1/jwt/exp/verify/vulnerable")
def jwt_exp_vulnerable(payload: TokenRequest):
    """Vulnerable verifier explicitly skips expiration validation and does not require exp."""
    try:
        decoded = jwt.decode(
            payload.token,
            WEAK_SECRET,
            algorithms=["HS256"],
            options={"verify_exp": False},
        )
        return {"status": "success", "data": decoded, "warning": "Zafiyet: exp doğrulanmıyor."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token veya imza.")


@app.post("/api/v1/jwt/exp/verify/secure")
def jwt_exp_secure(payload: TokenRequest):
    try:
        decoded = jwt.decode(
            payload.token,
            WEAK_SECRET,
            algorithms=["HS256"],
            options={"require": ["exp"]},
        )
        return {"status": "success", "data": decoded, "message": "Token imzası ve exp claim doğrulandı."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz, süresi dolmuş veya exp claim'i eksik token.")


async def _read_json_object(request: Request) -> dict[str, Any]:
    try:
        body = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Geçerli JSON gövdesi gerekli.")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="JSON gövdesi bir nesne olmalıdır.")
    return body


@app.post("/api/v1/content-type/check/vulnerable")
async def content_type_vulnerable(request: Request):
    body = await _read_json_object(request)
    return {"status": "accepted", "data": body, "warning": "Zafiyet: Content-Type denetlenmedi."}


@app.post("/api/v1/content-type/check/secure")
async def content_type_secure(request: Request):
    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/json":
        raise HTTPException(status_code=415, detail="Content-Type application/json olmalıdır.")
    body = await _read_json_object(request)
    return {"status": "accepted", "data": body, "message": "JSON içerik tipi doğrulandı."}


@app.post("/api/v1/auth/reset/request/vulnerable")
def reset_request_vulnerable(payload: EmailAddressRequest):
    email = payload.email.strip().lower()
    if email not in REGISTERED_EMAILS:
        raise HTTPException(status_code=404, detail="Bu e-posta adresi için hesap bulunamadı.")
    return {"status": "accepted", "message": "Parola sıfırlama bağlantısı gönderildi."}


@app.post("/api/v1/auth/reset/request/secure")
def reset_request_secure(payload: EmailAddressRequest):
    # Always return the same status and message whether or not the account exists.
    if payload.email.strip().lower() in REGISTERED_EMAILS:
        # A real service would enqueue the reset email here.
        pass
    return {"status": "accepted", "message": "Adres kayıtlıysa parola sıfırlama bağlantısı gönderildi."}


@app.post("/api/v1/webhooks/events/vulnerable")
async def webhook_vulnerable(request: Request):
    body = await _read_json_object(request)
    return {
        "status": "accepted",
        "event": body,
        "warning": "Zafiyet: Webhook HMAC imzası kontrol edilmedi.",
    }


@app.post("/api/v1/webhooks/events/secure")
async def webhook_secure(request: Request, x_webhook_signature: str = Header(default="", alias="X-Webhook-Signature")):
    raw_body = await request.body()
    expected = "sha256=" + hmac.new(
        WEBHOOK_HMAC_SECRET.encode("utf-8"), raw_body, hashlib.sha256
    ).hexdigest()
    if not x_webhook_signature or not hmac.compare_digest(x_webhook_signature, expected):
        raise HTTPException(status_code=401, detail="Eksik veya geçersiz webhook imzası.")
    body = await _read_json_object(request)
    return {"status": "accepted", "event": body, "message": "Webhook imzası doğrulandı."}


# Ten additional API security lab scenarios (41-50)
# ---------------------------------------------------------

class RecoveryCodeRequest(BaseModel):
    user_id: int
    code: str


class ResetTokenConsumeRequest(BaseModel):
    token: str


class PaymentChargeRequest(BaseModel):
    amount: float
    idempotency_key: str


class PasswordChangeRequest(BaseModel):
    new_password: str
    current_password: Optional[str] = None


class RecordActionRequest(BaseModel):
    record_id: int


EXPECTED_JWT_ISSUER = "keensafe-auth"
EXPECTED_JWT_AUDIENCE = "keensafe-api"
REVOKED_JTIS = {"revoked-demo-001"}

RESET_TOKEN_DEFAULTS = {
    "reset-replay-demo": {
        "email": "burak@keensafe.local",
        "expires_at": int(time.time()) + 86400,
        "used": False,
    },
    "reset-expired-demo": {
        "email": "burak@keensafe.local",
        "expires_at": int(time.time()) - 60,
        "used": False,
    },
}
RESET_TOKEN_DB = copy.deepcopy(RESET_TOKEN_DEFAULTS)

RECOVERY_CODE_DEFAULTS = {
    "RECOVERY-DEMO-002": {"user_id": 2, "used": False},
}
RECOVERY_CODE_DB = copy.deepcopy(RECOVERY_CODE_DEFAULTS)

RATE_LIMIT_MAX_REQUESTS = 2
VULNERABLE_XFF_COUNTS: dict[str, int] = {}
SECURE_CLIENT_IP_COUNTS: dict[str, int] = {}

PAYMENT_TOTAL_DEFAULTS = {2: 0.0}
PAYMENT_TOTALS = copy.deepcopy(PAYMENT_TOTAL_DEFAULTS)
PROCESSED_IDEMPOTENCY_KEYS: set[str] = set()

DEMO_INTEGRATION_API_KEY = "lab-demo-api-key"
CURRENT_PASSWORD_DEFAULTS = {1: "admin-demo-password", 2: "burak-demo-password"}
CURRENT_PASSWORDS = copy.deepcopy(CURRENT_PASSWORD_DEFAULTS)


@app.post("/api/v1/jwt/claims/verify/vulnerable")
def jwt_claims_vulnerable(payload: TokenRequest):
    """Validates the signature and normal time checks but ignores iss and aud."""
    try:
        decoded = jwt.decode(
            payload.token,
            WEAK_SECRET,
            algorithms=["HS256"],
            options={"verify_iss": False, "verify_aud": False},
        )
        return {"status": "success", "data": decoded, "warning": "iss/aud claim'leri denetlenmedi."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token veya imza.")


@app.post("/api/v1/jwt/claims/verify/secure")
def jwt_claims_secure(payload: TokenRequest):
    try:
        decoded = jwt.decode(
            payload.token,
            WEAK_SECRET,
            algorithms=["HS256"],
            issuer=EXPECTED_JWT_ISSUER,
            audience=EXPECTED_JWT_AUDIENCE,
            options={"require": ["exp", "iss", "aud"]},
        )
        return {"status": "success", "data": decoded, "message": "iss/aud claim'leri doğrulandı."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token veya issuer/audience claim'i.")


@app.post("/api/v1/jwt/session/verify/vulnerable")
def jwt_session_vulnerable(payload: TokenRequest):
    """A valid signed token is accepted even when its jti has been revoked."""
    try:
        decoded = jwt.decode(payload.token, WEAK_SECRET, algorithms=["HS256"])
        return {"status": "success", "data": decoded, "warning": "Oturum iptal listesi kontrol edilmedi."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token veya imza.")


@app.post("/api/v1/jwt/session/verify/secure")
def jwt_session_secure(payload: TokenRequest):
    try:
        decoded = jwt.decode(
            payload.token,
            WEAK_SECRET,
            algorithms=["HS256"],
            options={"require": ["exp", "jti"]},
        )
        if decoded["jti"] in REVOKED_JTIS:
            raise HTTPException(status_code=401, detail="Oturum iptal edilmiş.")
        return {"status": "success", "data": decoded, "message": "Oturum iptal listesi kontrol edildi."}
    except HTTPException:
        raise
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token veya imza.")


@app.post("/api/v1/auth/reset/consume/vulnerable")
def reset_consume_vulnerable(payload: ResetTokenConsumeRequest):
    token_record = RESET_TOKEN_DB.get(payload.token)
    if not token_record:
        raise HTTPException(status_code=400, detail="Geçersiz sıfırlama token'ı.")
    # Vulnerability: expiration and one-time-use state are ignored.
    return {
        "status": "success",
        "email": token_record["email"],
        "warning": "Token süresi ve daha önce kullanılıp kullanılmadığı doğrulanmadı.",
    }


@app.post("/api/v1/auth/reset/consume/secure")
def reset_consume_secure(payload: ResetTokenConsumeRequest):
    token_record = RESET_TOKEN_DB.get(payload.token)
    if not token_record or token_record["expires_at"] <= int(time.time()) or token_record["used"]:
        raise HTTPException(status_code=400, detail="Geçersiz, süresi dolmuş veya kullanılmış token.")
    token_record["used"] = True
    return {"status": "success", "email": token_record["email"], "message": "Token tek kullanımlık olarak tüketildi."}


@app.post("/api/v1/auth/mfa/recovery/vulnerable")
def mfa_recovery_vulnerable(payload: RecoveryCodeRequest):
    code_record = RECOVERY_CODE_DB.get(payload.code)
    if not code_record or code_record["user_id"] != payload.user_id:
        raise HTTPException(status_code=401, detail="Geçersiz kurtarma kodu.")
    # Vulnerability: accepted recovery codes are not marked as consumed.
    return {"status": "success", "user_id": payload.user_id, "warning": "Kurtarma kodu tekrar kullanılabilir."}


@app.post("/api/v1/auth/mfa/recovery/secure")
def mfa_recovery_secure(payload: RecoveryCodeRequest):
    code_record = RECOVERY_CODE_DB.get(payload.code)
    if not code_record or code_record["user_id"] != payload.user_id or code_record["used"]:
        raise HTTPException(status_code=401, detail="Geçersiz veya kullanılmış kurtarma kodu.")
    code_record["used"] = True
    return {"status": "success", "user_id": payload.user_id, "message": "Kurtarma kodu tüketildi."}


@app.get("/api/v1/catalog/page/vulnerable")
def catalog_page_vulnerable(limit: int = 20):
    if limit < 1:
        raise HTTPException(status_code=400, detail="limit pozitif olmalıdır.")
    # Demo safety cap prevents large allocations; the requested page size is still unbounded.
    rows = [{"id": row_id} for row_id in range(1, min(limit, 500) + 1)]
    return {
        "status": "success",
        "requested_limit": limit,
        "returned_count": len(rows),
        "warning": "Zafiyet: İstemcinin page size değeri için üst sınır yok.",
    }


@app.get("/api/v1/catalog/page/secure")
def catalog_page_secure(limit: int = 20):
    if limit < 1 or limit > 100:
        raise HTTPException(status_code=400, detail="limit 1 ile 100 arasında olmalıdır.")
    return {"status": "success", "requested_limit": limit, "returned_count": limit}


@app.post("/api/v1/auth/forwarded-limit/vulnerable")
def forwarded_limit_vulnerable(request: Request):
    # Vulnerability: caller-controlled X-Forwarded-For selects the rate-limit bucket.
    forwarded_for = request.headers.get("x-forwarded-for", "")
    client_ip = (
        forwarded_for.split(",")[0].strip()
        if forwarded_for
        else (request.client.host if request.client else "unknown")
    )
    count = VULNERABLE_XFF_COUNTS.get(client_ip, 0) + 1
    VULNERABLE_XFF_COUNTS[client_ip] = count
    if count > RATE_LIMIT_MAX_REQUESTS:
        raise HTTPException(status_code=429, detail="Çok fazla istek.")
    return {"status": "accepted", "rate_limit_key": client_ip}


@app.post("/api/v1/auth/forwarded-limit/secure")
def forwarded_limit_secure(request: Request):
    # Only the direct peer is trusted here; production deployments must configure trusted proxies.
    client_ip = request.client.host if request.client else "unknown"
    count = SECURE_CLIENT_IP_COUNTS.get(client_ip, 0) + 1
    SECURE_CLIENT_IP_COUNTS[client_ip] = count
    if count > RATE_LIMIT_MAX_REQUESTS:
        raise HTTPException(status_code=429, detail="Çok fazla istek.")
    return {"status": "accepted", "rate_limit_key": client_ip}


@app.post("/api/v1/payments/charge/vulnerable")
def payment_charge_vulnerable(payload: PaymentChargeRequest):
    if payload.amount <= 0 or not payload.idempotency_key.strip():
        raise HTTPException(status_code=400, detail="Pozitif tutar ve idempotency key gerekli.")
    # Vulnerability: key is ignored, so an identical retry charges again.
    PAYMENT_TOTALS[2] += payload.amount
    return {"status": "charged", "total_charged": PAYMENT_TOTALS[2], "warning": "Tekrarlı istek ayıklanmadı."}


@app.post("/api/v1/payments/charge/secure")
def payment_charge_secure(payload: PaymentChargeRequest):
    if payload.amount <= 0 or not payload.idempotency_key.strip():
        raise HTTPException(status_code=400, detail="Pozitif tutar ve idempotency key gerekli.")
    if payload.idempotency_key in PROCESSED_IDEMPOTENCY_KEYS:
        return {"status": "duplicate", "total_charged": PAYMENT_TOTALS[2]}
    PROCESSED_IDEMPOTENCY_KEYS.add(payload.idempotency_key)
    PAYMENT_TOTALS[2] += payload.amount
    return {"status": "charged", "total_charged": PAYMENT_TOTALS[2]}


@app.get("/api/v1/integrations/check/vulnerable")
def integration_key_vulnerable(api_key: str = ""):
    if api_key != DEMO_INTEGRATION_API_KEY:
        raise HTTPException(status_code=401, detail="Geçersiz API key.")
    return {"status": "authorized", "warning": "API key query string üzerinden kabul edildi."}


@app.get("/api/v1/integrations/check/secure")
def integration_key_secure(x_api_key: str = Header(default="", alias="X-API-Key")):
    if x_api_key != DEMO_INTEGRATION_API_KEY:
        raise HTTPException(status_code=401, detail="Geçersiz veya eksik API key.")
    return {"status": "authorized", "message": "API key header üzerinden doğrulandı."}


@app.put("/api/v1/users/{target_id}/password/vulnerable")
def change_password_vulnerable(
    target_id: int,
    payload: PasswordChangeRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
):
    caller_id = _parse_demo_user_id(x_authorization)
    if caller_id != target_id:
        raise HTTPException(status_code=403, detail="Yalnızca kendi parolanızı değiştirebilirsiniz.")
    CURRENT_PASSWORDS[target_id] = payload.new_password
    return {"status": "changed", "warning": "Mevcut parola yeniden doğrulanmadı."}


@app.put("/api/v1/users/{target_id}/password/secure")
def change_password_secure(
    target_id: int,
    payload: PasswordChangeRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
):
    caller_id = _parse_demo_user_id(x_authorization)
    if caller_id != target_id:
        raise HTTPException(status_code=403, detail="Yalnızca kendi parolanızı değiştirebilirsiniz.")
    if not payload.current_password or payload.current_password != CURRENT_PASSWORDS[target_id]:
        raise HTTPException(status_code=403, detail="Mevcut parola doğrulanamadı.")
    CURRENT_PASSWORDS[target_id] = payload.new_password
    return {"status": "changed", "message": "Mevcut parola doğrulandı."}


@app.post("/api/v1/admin/records/vulnerable")
def method_override_vulnerable(
    payload: RecordActionRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
    x_http_method_override: str = Header(default="", alias="X-HTTP-Method-Override"),
):
    _parse_demo_user_id(x_authorization)
    effective_method = x_http_method_override.upper() or "POST"
    if effective_method == "DELETE":
        return {"status": "deleted", "record_id": payload.record_id, "warning": "Override header yetki kontrolünü aştı."}
    return {"status": "unchanged", "record_id": payload.record_id}


@app.post("/api/v1/admin/records/secure")
def method_override_secure(
    payload: RecordActionRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
    x_http_method_override: str = Header(default="", alias="X-HTTP-Method-Override"),
):
    if x_http_method_override:
        raise HTTPException(status_code=400, detail="HTTP method override desteklenmiyor.")
    caller_id = _parse_demo_user_id(x_authorization)
    if USERS_DB[caller_id]["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin yetkisi gerektirir.")
    return {"status": "processed", "record_id": payload.record_id}


# Five additional API security lab scenarios (51-55)
# ---------------------------------------------------------

class OAuthStateCallbackRequest(BaseModel):
    authorization_code: str
    state: Optional[str] = None


class SessionLoginRequest(BaseModel):
    username: str
    password: str
    session_id: Optional[str] = None


class PasswordPolicyRequest(BaseModel):
    password: str


class EmailChangeOwnershipRequest(BaseModel):
    new_email: str
    verification_code: Optional[str] = None


class ApiKeyRotationRequest(BaseModel):
    user_id: int
    current_key: str
    new_key: str


EXPECTED_OAUTH_STATE = "oauth-state-demo-001"
OAUTH_STATE_USED = False
SESSION_LOGIN_PASSWORDS = {"admin": "admin-demo-password", "burak": "burak-demo-password"}
EMAIL_OWNERSHIP_CODE = "email-verify-demo-002"
EMAIL_OWNERSHIP_STATE_DEFAULTS = {
    2: {"code": EMAIL_OWNERSHIP_CODE, "used": False},
}
EMAIL_OWNERSHIP_STATE = copy.deepcopy(EMAIL_OWNERSHIP_STATE_DEFAULTS)
EMAILS_BY_USER_DEFAULTS = {1: "admin@keensafe.local", 2: "burak@keensafe.local"}
EMAILS_BY_USER = copy.deepcopy(EMAILS_BY_USER_DEFAULTS)
API_KEY_STORE_DEFAULTS = {2: {"burak-api-key-v1"}}
API_KEY_STORE = copy.deepcopy(API_KEY_STORE_DEFAULTS)


@app.post("/api/v1/oauth/callback/vulnerable")
def oauth_callback_vulnerable(payload: OAuthStateCallbackRequest):
    # Vulnerability: authorization response is accepted without binding it to a client state value.
    return {
        "status": "accepted",
        "access_token": f"vuln_access_for_{payload.authorization_code}",
        "warning": "OAuth state doğrulanmadı.",
    }


@app.post("/api/v1/oauth/callback/secure")
def oauth_callback_secure(payload: OAuthStateCallbackRequest):
    global OAUTH_STATE_USED
    if (
        OAUTH_STATE_USED
        or not payload.state
        or not hmac.compare_digest(payload.state, EXPECTED_OAUTH_STATE)
    ):
        raise HTTPException(status_code=401, detail="Eksik veya geçersiz OAuth state.")
    OAUTH_STATE_USED = True
    return {
        "status": "accepted",
        "access_token": f"secure_access_for_{payload.authorization_code}",
        "message": "OAuth state doğrulandı.",
    }


@app.post("/api/v1/auth/session/login/vulnerable")
def session_login_vulnerable(payload: SessionLoginRequest):
    user = next((row for row in USERS_DB.values() if row["username"] == payload.username), None)
    if not user or SESSION_LOGIN_PASSWORDS.get(payload.username) != payload.password:
        raise HTTPException(status_code=401, detail="Geçersiz kullanıcı.")
    # Vulnerability: a caller-supplied pre-authentication session ID survives login.
    session_id = payload.session_id or secrets.token_urlsafe(16)
    return {"status": "authenticated", "user_id": user["id"], "session_id": session_id}


@app.post("/api/v1/auth/session/login/secure")
def session_login_secure(payload: SessionLoginRequest):
    user = next((row for row in USERS_DB.values() if row["username"] == payload.username), None)
    if not user or SESSION_LOGIN_PASSWORDS.get(payload.username) != payload.password:
        raise HTTPException(status_code=401, detail="Geçersiz kullanıcı.")
    # Rotate the session identifier after authentication; ignore any supplied pre-auth ID.
    return {
        "status": "authenticated",
        "user_id": user["id"],
        "session_id": secrets.token_urlsafe(32),
        "message": "Oturum kimliği yenilendi.",
    }


@app.post("/api/v1/auth/password-policy/vulnerable")
def password_policy_vulnerable(payload: PasswordPolicyRequest):
    if not payload.password:
        raise HTTPException(status_code=400, detail="Parola boş olamaz.")
    return {"status": "accepted", "warning": "Parola gücü veya uzunluğu denetlenmedi."}


@app.post("/api/v1/auth/password-policy/secure")
def password_policy_secure(payload: PasswordPolicyRequest):
    password = payload.password
    meets_policy = (
        len(password) >= 12
        and any(char.islower() for char in password)
        and any(char.isupper() for char in password)
        and any(char.isdigit() for char in password)
        and any(not char.isalnum() for char in password)
    )
    if not meets_policy or password.lower() in {"password123!", "qwerty123456!"}:
        raise HTTPException(status_code=400, detail="Parola en az 12 karakter ve karmaşık olmalıdır.")
    return {"status": "accepted", "message": "Parola politikası karşılandı."}


@app.put("/api/v1/users/{target_id}/email/ownership/vulnerable")
def email_ownership_vulnerable(
    target_id: int,
    payload: EmailChangeOwnershipRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
):
    caller_id = _parse_demo_user_id(x_authorization)
    if caller_id != target_id:
        raise HTTPException(status_code=403, detail="Yalnızca kendi e-postanızı değiştirebilirsiniz.")
    EMAILS_BY_USER[target_id] = payload.new_email
    return {"status": "updated", "email": payload.new_email, "warning": "Yeni e-posta sahipliği doğrulanmadı."}


@app.put("/api/v1/users/{target_id}/email/ownership/secure")
def email_ownership_secure(
    target_id: int,
    payload: EmailChangeOwnershipRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
):
    caller_id = _parse_demo_user_id(x_authorization)
    if caller_id != target_id:
        raise HTTPException(status_code=403, detail="Yalnızca kendi e-postanızı değiştirebilirsiniz.")
    ownership_state = EMAIL_OWNERSHIP_STATE.get(target_id)
    if (
        not ownership_state
        or ownership_state["used"]
        or not payload.verification_code
        or not hmac.compare_digest(payload.verification_code, ownership_state["code"])
    ):
        raise HTTPException(status_code=403, detail="Yeni e-posta adresinin sahipliği doğrulanamadı.")
    ownership_state["used"] = True
    EMAILS_BY_USER[target_id] = payload.new_email
    return {"status": "updated", "email": payload.new_email, "message": "E-posta sahipliği doğrulandı."}


@app.post("/api/v1/auth/api-key/rotate/vulnerable")
def api_key_rotate_vulnerable(payload: ApiKeyRotationRequest):
    active_keys = API_KEY_STORE.get(payload.user_id)
    if not active_keys or payload.current_key not in active_keys:
        raise HTTPException(status_code=401, detail="Geçersiz mevcut API key.")
    # Vulnerability: the old credential remains active after rotation.
    active_keys.add(payload.new_key)
    return {"status": "rotated", "active_keys": sorted(active_keys), "warning": "Eski key iptal edilmedi."}


@app.post("/api/v1/auth/api-key/rotate/secure")
def api_key_rotate_secure(payload: ApiKeyRotationRequest):
    active_keys = API_KEY_STORE.get(payload.user_id)
    if not active_keys or payload.current_key not in active_keys:
        raise HTTPException(status_code=401, detail="Geçersiz mevcut API key.")
    if not payload.new_key.strip() or payload.new_key == payload.current_key:
        raise HTTPException(status_code=400, detail="Yeni API key boş olamaz ve mevcut key'den farklı olmalıdır.")
    # Replace the old key atomically so it cannot be used after rotation.
    API_KEY_STORE[payload.user_id] = {payload.new_key}
    return {"status": "rotated", "active_keys": [payload.new_key], "message": "Eski key iptal edildi."}


# Five additional API security lab scenarios (56-60)
# ---------------------------------------------------------

class OAuthCodeExchangeRequest(BaseModel):
    code: str


class AccountRegistrationRequest(BaseModel):
    email: str


class GraphQLBatchRequest(BaseModel):
    queries: list[str]


OAUTH_AUTH_CODE_DEFAULTS = {"oauth-code-demo-001": {"used": False}}
OAUTH_AUTH_CODE_DB = copy.deepcopy(OAUTH_AUTH_CODE_DEFAULTS)

OAUTH_REPORTS_SCOPE = "reports:export"

ACCOUNT_EMAILS_DEFAULTS = {"admin@keensafe.local", "burak@keensafe.local"}
ACCOUNT_EMAILS = copy.deepcopy(ACCOUNT_EMAILS_DEFAULTS)

WEBHOOK_REPLAY_SECRET = "keensafe-webhook-replay-demo-secret"
PROCESSED_WEBHOOK_EVENT_IDS: set[str] = set()


@app.post("/api/v1/oauth/exchange/vulnerable")
def oauth_exchange_vulnerable(payload: OAuthCodeExchangeRequest):
    if payload.code not in OAUTH_AUTH_CODE_DB:
        raise HTTPException(status_code=400, detail="Geçersiz authorization code.")
    # Vulnerability: a valid authorization code is not consumed after exchange.
    return {
        "status": "success",
        "access_token": f"vuln-token-for-{payload.code}",
        "warning": "Authorization code tekrar kullanılabilir.",
    }


@app.post("/api/v1/oauth/exchange/secure")
def oauth_exchange_secure(payload: OAuthCodeExchangeRequest):
    code_record = OAUTH_AUTH_CODE_DB.get(payload.code)
    if not code_record or code_record["used"]:
        raise HTTPException(status_code=400, detail="Geçersiz veya kullanılmış authorization code.")
    code_record["used"] = True
    return {"status": "success", "access_token": f"secure-token-for-{payload.code}"}


@app.post("/api/v1/oauth/reports/vulnerable")
def oauth_reports_vulnerable(payload: TokenRequest):
    try:
        claims = jwt.decode(
            payload.token,
            WEAK_SECRET,
            algorithms=["HS256"],
            options={"verify_aud": False},
        )
        return {
            "status": "exported",
            "sub": claims.get("sub"),
            "warning": "OAuth scope kontrol edilmedi.",
        }
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz access token.")


@app.post("/api/v1/oauth/reports/secure")
def oauth_reports_secure(payload: TokenRequest):
    try:
        claims = jwt.decode(
            payload.token,
            WEAK_SECRET,
            algorithms=["HS256"],
            options={"require": ["exp", "sub", "scope"], "verify_aud": False},
        )
        scopes = set(claims["scope"].split())
        if OAUTH_REPORTS_SCOPE not in scopes:
            raise HTTPException(status_code=403, detail="reports:export scope gerekli.")
        return {"status": "exported", "sub": claims["sub"]}
    except HTTPException:
        raise
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz access token.")


@app.post("/api/v1/auth/register/email/vulnerable")
def register_email_vulnerable(payload: AccountRegistrationRequest):
    if payload.email in ACCOUNT_EMAILS:
        raise HTTPException(status_code=409, detail="E-posta zaten kayıtlı.")
    # Vulnerability: uniqueness comparison is case-sensitive and does not canonicalize input.
    ACCOUNT_EMAILS.add(payload.email)
    return {"status": "registered", "email": payload.email, "warning": "E-posta normalize edilmedi."}


@app.post("/api/v1/auth/register/email/secure")
def register_email_secure(payload: AccountRegistrationRequest):
    canonical_email = payload.email.strip().casefold()
    if not canonical_email or canonical_email in {email.casefold() for email in ACCOUNT_EMAILS}:
        raise HTTPException(status_code=409, detail="E-posta zaten kayıtlı veya geçersiz.")
    ACCOUNT_EMAILS.add(canonical_email)
    return {"status": "registered", "email": canonical_email}


@app.post("/api/v1/webhooks/replay/vulnerable")
async def webhook_replay_vulnerable(
    request: Request,
    x_webhook_signature: str = Header(default="", alias="X-Webhook-Signature"),
):
    raw_body = await request.body()
    expected = "sha256=" + hmac.new(
        WEBHOOK_REPLAY_SECRET.encode("utf-8"), raw_body, hashlib.sha256
    ).hexdigest()
    if not x_webhook_signature or not hmac.compare_digest(x_webhook_signature, expected):
        raise HTTPException(status_code=401, detail="Geçersiz webhook imzası.")
    body = await _read_json_object(request)
    # Vulnerability: authentic signatures are accepted repeatedly; no freshness or replay ID check.
    return {"status": "accepted", "event_id": body.get("event_id"), "warning": "Webhook tekrar oynatılabilir."}


@app.post("/api/v1/webhooks/replay/secure")
async def webhook_replay_secure(
    request: Request,
    x_webhook_signature: str = Header(default="", alias="X-Webhook-Signature"),
    x_webhook_timestamp: str = Header(default="", alias="X-Webhook-Timestamp"),
):
    raw_body = await request.body()
    try:
        timestamp = int(x_webhook_timestamp)
    except ValueError:
        raise HTTPException(status_code=401, detail="Webhook timestamp eksik veya geçersiz.")
    if abs(int(time.time()) - timestamp) > 300:
        raise HTTPException(status_code=401, detail="Webhook timestamp zaman penceresi dışında.")
    signed_content = x_webhook_timestamp.encode("ascii") + b"." + raw_body
    expected = "sha256=" + hmac.new(
        WEBHOOK_REPLAY_SECRET.encode("utf-8"), signed_content, hashlib.sha256
    ).hexdigest()
    if not x_webhook_signature or not hmac.compare_digest(x_webhook_signature, expected):
        raise HTTPException(status_code=401, detail="Geçersiz webhook imzası.")
    body = await _read_json_object(request)
    event_id = body.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        raise HTTPException(status_code=400, detail="event_id zorunludur.")
    if event_id in PROCESSED_WEBHOOK_EVENT_IDS:
        raise HTTPException(status_code=409, detail="Webhook olayı daha önce işlendi.")
    PROCESSED_WEBHOOK_EVENT_IDS.add(event_id)
    return {"status": "accepted", "event_id": event_id, "message": "İmza ve tekrar oynatma kontrol edildi."}


@app.post("/api/v1/graphql/batch/vulnerable")
def graphql_batch_vulnerable(payload: GraphQLBatchRequest):
    if not payload.queries:
        raise HTTPException(status_code=400, detail="En az bir sorgu gerekli.")
    # This simulator records fan-out without executing expensive database resolvers.
    return {
        "status": "accepted",
        "query_count": len(payload.queries),
        "warning": "Sorgu batch boyutu için üst sınır yok.",
    }


@app.post("/api/v1/graphql/batch/secure")
def graphql_batch_secure(payload: GraphQLBatchRequest):
    if not 1 <= len(payload.queries) <= 10:
        raise HTTPException(status_code=413, detail="Batch başına en fazla 10 sorgu gönderilebilir.")
    return {"status": "accepted", "query_count": len(payload.queries)}


# Ten additional API security lab scenarios (61-70)
# ---------------------------------------------------------

class NoSQLLoginRequest(BaseModel):
    username: str
    password: Any


class DirectoryLoginRequest(BaseModel):
    username: str
    password: str


class XmlExpansionRequest(BaseModel):
    document: str


class InventoryReservationRequest(BaseModel):
    user_id: int
    quantity: int


class MfaUserCodeRequest(BaseModel):
    user_id: int
    code: str


class OutboundTlsProbe(BaseModel):
    host: str
    certificate_valid: bool


NOSQL_DEMO_USERS = {"admin": "admin-demo-password", "burak": "burak-demo-password"}
DIRECTORY_DEMO_USERS = {"admin": "admin-demo-password", "burak": "burak-demo-password"}
XPATH_DEMO_USERS = {"admin": "admin-demo-password", "burak": "burak-demo-password"}

JWT_KID_DEMO_SECRET = "keensafe-kid-path-demo-secret"
JWT_KID_PATH_KEYS = {
    "keys/primary.key": WEAK_SECRET,
    "internal-signing.key": JWT_KID_DEMO_SECRET,
}

INVENTORY_STOCK_DEFAULT = 5
INVENTORY_STOCK = INVENTORY_STOCK_DEFAULT
MFA_CODE_USER_BINDINGS = {"mfa-demo-code-123456": 2}


@app.post("/api/v1/auth/nosql-login/vulnerable")
def nosql_login_vulnerable(payload: NoSQLLoginRequest):
    stored_password = NOSQL_DEMO_USERS.get(payload.username)
    if stored_password is None:
        raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")
    # Simulates an unsafe document query: a client-supplied $ne operator alters the filter.
    if isinstance(payload.password, dict) and "$ne" in payload.password:
        if stored_password != payload.password["$ne"]:
            return {"status": "authenticated", "username": payload.username, "warning": "NoSQL operatörü filtreye işlendi."}
    elif payload.password == stored_password:
        return {"status": "authenticated", "username": payload.username}
    raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")


@app.post("/api/v1/auth/nosql-login/secure")
def nosql_login_secure(payload: NoSQLLoginRequest):
    if not isinstance(payload.password, str):
        raise HTTPException(status_code=401, detail="Parola metin olmalıdır.")
    if NOSQL_DEMO_USERS.get(payload.username) != payload.password:
        raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")
    return {"status": "authenticated", "username": payload.username}


@app.post("/api/v1/auth/directory-login/vulnerable")
def directory_login_vulnerable(payload: DirectoryLoginRequest):
    # Simulates unsafe LDAP filter concatenation where wildcard syntax changes the search.
    if any(char in payload.username for char in "*()"):
        return {"status": "authenticated", "username": "admin", "warning": "LDAP filtresi girdiden etkilendi."}
    if DIRECTORY_DEMO_USERS.get(payload.username) == payload.password:
        return {"status": "authenticated", "username": payload.username}
    raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")


@app.post("/api/v1/auth/directory-login/secure")
def directory_login_secure(payload: DirectoryLoginRequest):
    if any(char in payload.username for char in "*()\\\x00"):
        raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")
    if DIRECTORY_DEMO_USERS.get(payload.username) != payload.password:
        raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")
    return {"status": "authenticated", "username": payload.username}


@app.post("/api/v1/auth/xpath-login/vulnerable")
def xpath_login_vulnerable(payload: DirectoryLoginRequest):
    # Simulates an XPath predicate built from raw input; quote injection can make it true.
    if "' or '1'='1" in payload.username.lower():
        return {"status": "authenticated", "username": "admin", "warning": "XPath koşulu girdiden etkilendi."}
    if XPATH_DEMO_USERS.get(payload.username) == payload.password:
        return {"status": "authenticated", "username": payload.username}
    raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")


@app.post("/api/v1/auth/xpath-login/secure")
def xpath_login_secure(payload: DirectoryLoginRequest):
    if any(char in payload.username for char in "'\"()"):
        raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")
    if XPATH_DEMO_USERS.get(payload.username) != payload.password:
        raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")
    return {"status": "authenticated", "username": payload.username}


@app.post("/api/v1/xml/entity-expansion/vulnerable")
def xml_expansion_vulnerable(payload: XmlExpansionRequest):
    # Do not expand entities in this lab simulation; report the potential amplification only.
    declaration_count = payload.document.upper().count("<!ENTITY")
    expansion_estimate = 2 ** min(declaration_count, 30)
    return {
        "status": "accepted",
        "entity_declarations": declaration_count,
        "estimated_expansion_factor": expansion_estimate,
        "warning": "DTD entity expansion için kaynak sınırı uygulanmadı.",
    }


@app.post("/api/v1/xml/entity-expansion/secure")
def xml_expansion_secure(payload: XmlExpansionRequest):
    normalized = payload.document.upper()
    if "<!DOCTYPE" in normalized or "<!ENTITY" in normalized:
        raise HTTPException(status_code=400, detail="DTD ve entity tanımları kabul edilmiyor.")
    return {"status": "accepted", "message": "DTD/entity expansion devre dışı."}


@app.post("/api/v1/requests/body-size/vulnerable")
async def body_size_vulnerable(request: Request):
    raw_body = await request.body()
    return {"status": "accepted", "body_bytes": len(raw_body), "warning": "İstek gövdesi boyutu sınırlandırılmadı."}


@app.post("/api/v1/requests/body-size/secure")
async def body_size_secure(request: Request):
    raw_body = await request.body()
    if len(raw_body) > 65536:
        raise HTTPException(status_code=413, detail="İstek gövdesi 64 KiB sınırını aşıyor.")
    return {"status": "accepted", "body_bytes": len(raw_body)}


@app.get("/api/v1/session/cookie/vulnerable")
def session_cookie_vulnerable():
    response = JSONResponse(content={"status": "ok"})
    response.headers["Set-Cookie"] = "session=demo-session; Path=/"
    return response


@app.get("/api/v1/session/cookie/secure")
def session_cookie_secure():
    response = JSONResponse(content={"status": "ok"})
    response.set_cookie(
        key="session",
        value="demo-session",
        path="/",
        httponly=True,
        secure=True,
        samesite="strict",
    )
    return response


@app.post("/api/v1/jwt/kid/verify/vulnerable")
def jwt_kid_vulnerable(payload: TokenRequest):
    try:
        header = jwt.get_unverified_header(payload.token)
        # Simulates a path-based key resolver, but maps only to in-memory demo keys.
        resolved_path = posixpath.normpath(posixpath.join("keys", str(header.get("kid", ""))))
        key = JWT_KID_PATH_KEYS.get(resolved_path)
        if not key:
            raise jwt.InvalidTokenError("Unknown key id")
        claims = jwt.decode(payload.token, key, algorithms=["HS256"])
        return {"status": "success", "data": claims, "warning": "kid yolu allowlist olmadan çözümlendi."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token veya key id.")


@app.post("/api/v1/jwt/kid/verify/secure")
def jwt_kid_secure(payload: TokenRequest):
    try:
        header = jwt.get_unverified_header(payload.token)
        if header.get("kid") != "primary.key":
            raise HTTPException(status_code=401, detail="İzin verilmeyen key id.")
        claims = jwt.decode(payload.token, WEAK_SECRET, algorithms=["HS256"])
        return {"status": "success", "data": claims}
    except HTTPException:
        raise
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token.")


@app.post("/api/v1/inventory/reserve/vulnerable")
def inventory_reserve_vulnerable(payload: InventoryReservationRequest):
    global INVENTORY_STOCK
    if payload.quantity < 1:
        raise HTTPException(status_code=400, detail="quantity pozitif olmalıdır.")
    # Vulnerability: requested quantity is never compared with the available stock.
    INVENTORY_STOCK -= payload.quantity
    return {"status": "reserved", "quantity": payload.quantity, "remaining_stock": INVENTORY_STOCK}


@app.post("/api/v1/inventory/reserve/secure")
def inventory_reserve_secure(payload: InventoryReservationRequest):
    global INVENTORY_STOCK
    if payload.quantity < 1:
        raise HTTPException(status_code=400, detail="quantity pozitif olmalıdır.")
    if payload.quantity > INVENTORY_STOCK:
        raise HTTPException(status_code=409, detail="İstenen miktar stokta yok.")
    INVENTORY_STOCK -= payload.quantity
    return {"status": "reserved", "quantity": payload.quantity, "remaining_stock": INVENTORY_STOCK}


@app.post("/api/v1/auth/mfa/verify-binding/vulnerable")
def mfa_binding_vulnerable(payload: MfaUserCodeRequest):
    if payload.code not in MFA_CODE_USER_BINDINGS:
        raise HTTPException(status_code=401, detail="Geçersiz MFA kodu.")
    # Vulnerability: valid code is accepted without checking which user it belongs to.
    return {"status": "authenticated", "user_id": payload.user_id, "warning": "MFA kodu kullanıcıya bağlanmadı."}


@app.post("/api/v1/auth/mfa/verify-binding/secure")
def mfa_binding_secure(payload: MfaUserCodeRequest):
    if MFA_CODE_USER_BINDINGS.get(payload.code) != payload.user_id:
        raise HTTPException(status_code=401, detail="MFA kodu bu kullanıcıya ait değil.")
    return {"status": "authenticated", "user_id": payload.user_id}


@app.post("/api/v1/outbound/tls/vulnerable")
def outbound_tls_vulnerable(payload: OutboundTlsProbe):
    # Lab simulation only: an outbound client configured with verify=False accepts any certificate.
    return {
        "status": "connected",
        "host": payload.host,
        "certificate_valid": payload.certificate_valid,
        "warning": "TLS sertifika doğrulaması yapılmadı.",
    }


@app.post("/api/v1/outbound/tls/secure")
def outbound_tls_secure(payload: OutboundTlsProbe):
    if not payload.certificate_valid:
        raise HTTPException(status_code=502, detail="Uzak TLS sertifikası doğrulanamadı.")
    return {"status": "connected", "host": payload.host, "certificate_valid": True}


# Ten additional API security lab scenarios (71-80)
# ---------------------------------------------------------

class OAuthRedirectUriRequest(BaseModel):
    redirect_uri: str


class SamlAssertionProbe(BaseModel):
    assertion_subject: str
    signed_subject: str
    signature_valid: bool


class WebSocketMessageProbe(BaseModel):
    room_id: int
    action: str


class ApiKeyScopeProbe(BaseModel):
    api_key: str
    action: str


class HttpFramingProbe(BaseModel):
    content_length: int
    transfer_encoding: str


class MfaLoginRequest(BaseModel):
    username: str
    password: str
    mfa_code: Optional[str] = None
    skip_mfa: bool = False


class AccountLinkRequest(BaseModel):
    user_id: int
    provider: str
    provider_subject: str
    verification_code: Optional[str] = None


class OAuthClientTokenRequest(BaseModel):
    client_id: str
    client_secret: Optional[str] = None


class SamlAudienceProbe(BaseModel):
    subject: str
    audience: str
    signature_valid: bool


class SamlReplayProbe(BaseModel):
    assertion_id: str
    signature_valid: bool


class ApiKeyExpiryProbe(BaseModel):
    api_key: str


class DiscountCheckoutRequest(BaseModel):
    discount_codes: list[str]


class PriceCheckoutRequest(BaseModel):
    product_id: str
    quantity: int
    unit_price: float


class ReferralClaimRequest(BaseModel):
    referrer_id: int
    new_user_id: int


class ResetForUserRequest(BaseModel):
    token: str
    user_id: int


class RefreshTokenProbe(BaseModel):
    refresh_token: str
    client_id: str


class SamlDestinationProbe(BaseModel):
    subject: str
    destination: str
    signature_valid: bool


class ArchiveExtractProbe(BaseModel):
    entry_name: str


class WebhookActionProbe(BaseModel):
    event_type: str
    event_id: str


class StorageObjectProbe(BaseModel):
    object_key: str
    acl: str


class UsernameRegistrationProbe(BaseModel):
    username: str


class GraphQLFragmentProbe(BaseModel):
    query: str


class WebSocketRateProbe(BaseModel):
    message: str


class WebhookTenantProbe(BaseModel):
    tenant_id: int
    event_type: str


class OAuthDevicePollRequest(BaseModel):
    device_code: str


class SamlResponseBindingProbe(BaseModel):
    in_response_to: str
    signature_valid: bool


class MagicLinkProbe(BaseModel):
    token: str
    action: str


class ApiKeyEnvironmentProbe(BaseModel):
    api_key: str
    environment: str


class PasswordHistoryRequest(BaseModel):
    user_id: int
    new_password: str


class CsrfEmailChangeRequest(BaseModel):
    new_email: str
    csrf_token: str


class TotpVerifyRequest(BaseModel):
    code: str


class RefreshRotationRequest(BaseModel):
    refresh_token: str


class OAuthCodeClientProbe(BaseModel):
    code: str
    client_id: str


class SessionValidationProbe(BaseModel):
    session_token: str


class OIDCAuthorizedPartyProbe(BaseModel):
    subject: str
    client_id: str
    audiences: list[str]
    azp: Optional[str] = None


class ResetOtpAttemptProbe(BaseModel):
    email: str
    code: str


class PersistedQueryProbe(BaseModel):
    query_hash: str
    query: str


class PkceMethodProbe(BaseModel):
    code: str
    code_verifier: str


class SamlConditionsProbe(BaseModel):
    subject: str
    not_before: int
    not_on_or_after: int
    signature_valid: bool


class WebAuthnOriginProbe(BaseModel):
    challenge: str
    origin: str
    signature_valid: bool


class RefundProbe(BaseModel):
    payment_id: str
    amount: float


class RefreshSenderProbe(BaseModel):
    refresh_token: str
    key_thumbprint: str


class UploadContentProbe(BaseModel):
    filename: str
    declared_mime: str
    content_base64: str


class ImageMetadataProbe(BaseModel):
    asset_id: str
    metadata: dict[str, Any]


class PasswordEnrollmentProbe(BaseModel):
    username: str
    password: str


class DeviceApprovalProbe(BaseModel):
    device_code: str


class DPoPRequestProbe(BaseModel):
    proof_valid: bool
    htm: str
    htu: str


class WebAuthnCounterProbe(BaseModel):
    credential_id: str
    sign_count: int


class SamlNameIdProbe(BaseModel):
    subject: str
    name_id_format: str
    signature_valid: bool


class OAuthIssuerProbe(BaseModel):
    code: str
    iss: str


class MonetaryCalculationProbe(BaseModel):
    unit_price: float
    quantity: int


class PolicyDecisionProbe(BaseModel):
    policy_service_available: bool
    allowed: bool


class SupportMessageProbe(BaseModel):
    message: str


class MfaPushApprovalProbe(BaseModel):
    challenge_id: str
    approved: bool
    displayed_number: str
    entered_number: str


class WebAuthnUserVerificationProbe(BaseModel):
    signature_valid: bool
    user_verified: bool


class GraphQLFragmentCycleProbe(BaseModel):
    fragments: dict[str, list[str]]


class AccountAuthenticationProbe(BaseModel):
    user_id: int


class OAuthRopcProbe(BaseModel):
    client_id: str
    username: str
    password: str


class CaptchaLoginProbe(BaseModel):
    username: str
    password: str
    captcha_token: str


class DPoPAccessTokenProbe(BaseModel):
    proof_valid: bool
    access_token: str
    ath: str


EXPECTED_OIDC_NONCE = "oidc-nonce-demo-001"
OIDC_NONCE_USED = False
ALLOWED_OAUTH_REDIRECT_URI = "https://client.keensafe.local/callback"
WEBSOCKET_ROOM_OWNERS = {1: 1, 2: 2}
API_KEY_SCOPE_MAP = {
    "readonly-demo-api-key": {"reports:read"},
    "admin-demo-api-key": {"reports:read", "users:delete"},
}
VULNERABLE_CACHE: dict[str, str] = {}

ACCOUNT_LINK_VERIFICATION_CODE = "link-account-demo-002"
LINKED_PROVIDER_ACCOUNTS: list[dict[str, Any]] = []
ACCOUNT_LINK_CODE_USED: set[int] = set()

EXPECTED_SAML_AUDIENCE = "https://keensafe.local/saml"
PROCESSED_SAML_ASSERTION_IDS: set[str] = set()
OAUTH_CLIENT_CREDENTIALS = {"keensafe-web": "keensafe-web-secret-demo"}

API_KEY_EXPIRY_DEFAULTS = {
    "expired-demo-api-key": int(time.time()) - 60,
    "active-demo-api-key": int(time.time()) + 86400,
}
API_KEY_EXPIRY_DB = copy.deepcopy(API_KEY_EXPIRY_DEFAULTS)

DISCOUNT_VALUES = {"DEMO10": 10, "WELCOME15": 15}
PRODUCT_PRICES = {"demo-product": 25.0}
REFERRAL_CLAIMS: set[int] = set()

RESET_TARGET_STATUS: dict[int, str] = {}
REFRESH_TOKEN_CLIENT_BINDINGS = {"refresh-demo-user-2": "keensafe-web"}
JWT_JKU_DEMO_SECRET = "keensafe-jku-demo-secret"
JWT_JKU_ALLOWED_MAP = {"https://keys.attacker.test/jwks.json": JWT_JKU_DEMO_SECRET}
EXPECTED_SAML_DESTINATION = "https://keensafe.local/saml/acs"
WEBHOOK_ACTION_SECRET = "keensafe-webhook-action-demo-secret"
ALLOWED_WEBHOOK_EVENT_TYPES = {"invoice.paid", "order.shipped"}
STORAGE_OBJECTS: dict[str, str] = {}
REGISTERED_USERNAMES_DEFAULTS = {"admin", "burak"}
REGISTERED_USERNAMES = copy.deepcopy(REGISTERED_USERNAMES_DEFAULTS)

WS_EVENT_COUNTS: dict[int, int] = {}
WS_EVENT_RATE_MAX = 2
WEBHOOK_TENANT_SECRETS = {1: "tenant-one-webhook-demo-secret", 2: "tenant-two-webhook-demo-secret"}
OAUTH_DEVICE_CODE_DEFAULTS = {"device-demo-code": {"last_poll_at": 0}}
OAUTH_DEVICE_CODE_DB = copy.deepcopy(OAUTH_DEVICE_CODE_DEFAULTS)
SAML_REQUEST_ID_DEFAULTS = {"saml-request-demo-001": False}
SAML_REQUEST_ID_DB = copy.deepcopy(SAML_REQUEST_ID_DEFAULTS)
MAGIC_LINK_DEFAULTS = {
    "magic-link-login-demo": {"user_id": 2, "purpose": "login", "used": False},
}
MAGIC_LINK_DB = copy.deepcopy(MAGIC_LINK_DEFAULTS)
API_KEY_ENV_BINDINGS = {"prod-only-demo-key": "production", "staging-demo-key": "staging"}
PASSWORD_HISTORY_DEFAULTS = {2: ["burak-old-password", "burak-current-password"]}
PASSWORD_HISTORY_DB = copy.deepcopy(PASSWORD_HISTORY_DEFAULTS)
CSRF_SESSION_SECRET = "csrf-session-binding-demo-secret"
CSRF_GLOBAL_TOKEN = "csrf-static-demo-token"
CSRF_SESSION_USERS = {"session-user-2": 2, "session-admin-1": 1}
CSRF_EMAIL_DEFAULTS = {1: "admin@keensafe.local", 2: "burak@keensafe.local"}
CSRF_EMAIL_DB = copy.deepcopy(CSRF_EMAIL_DEFAULTS)
TOTP_CODE_BINDINGS = {2: "654321"}
TOTP_USED_CODES: set[tuple[int, str]] = set()
PRIVATE_REPORTS = {1: {"email": "admin@keensafe.local", "balance": 1250}, 2: {"email": "burak@keensafe.local", "balance": 275}}
REFRESH_ROTATION_DEFAULTS = {
    "refresh-rotation-demo": {"user_id": 2, "active": True},
}
REFRESH_ROTATION_DB = copy.deepcopy(REFRESH_ROTATION_DEFAULTS)
OAUTH_CODE_CLIENT_BINDINGS = {"oauth-code-client-demo": "keensafe-mobile"}
SESSION_TOKEN_DEFAULTS = {
    "expired-session-demo": {"user_id": 2, "expires_at": 0},
    "active-session-demo": {"user_id": 2, "expires_at": int(time.time()) + 3600},
}
SESSION_TOKEN_DB = copy.deepcopy(SESSION_TOKEN_DEFAULTS)
OIDC_EXPECTED_CLIENT_ID = "keensafe-web"
RESET_OTP_DEFAULTS = {
    "burak@keensafe.local": {"code": "482910", "failed_attempts": 0, "locked": False},
}
RESET_OTP_DB = copy.deepcopy(RESET_OTP_DEFAULTS)
PERSISTED_QUERY_SAFE_TEXT = "query { viewer { id } }"
PERSISTED_QUERY_SAFE_HASH = hashlib.sha256(PERSISTED_QUERY_SAFE_TEXT.encode()).hexdigest()
PERSISTED_QUERY_ALLOWLIST = {PERSISTED_QUERY_SAFE_HASH: PERSISTED_QUERY_SAFE_TEXT}
PKCE_S256_VERIFIER = "strong-verifier-demo"
PKCE_S256_CHALLENGE = base64.urlsafe_b64encode(
    hashlib.sha256(PKCE_S256_VERIFIER.encode()).digest()
).rstrip(b"=").decode()
PKCE_CODE_DEFAULTS = {
    "pkce-plain-demo": {"challenge": "captured-verifier-demo", "method": "plain"},
    "pkce-s256-demo": {"challenge": PKCE_S256_CHALLENGE, "method": "S256"},
}
PKCE_CODE_DB = copy.deepcopy(PKCE_CODE_DEFAULTS)
WEBAUTHN_EXPECTED_ORIGIN = "https://keensafe.local"
WEBAUTHN_EXPECTED_CHALLENGE = "webauthn-challenge-demo-001"
PAYMENT_REFUND_DEFAULTS = {
    "payment-refund-demo": {"user_id": 2, "captured_amount": 100.0, "state": "captured"},
}
PAYMENT_REFUND_DB = copy.deepcopy(PAYMENT_REFUND_DEFAULTS)
REFRESH_SENDER_DEFAULTS = {
    "refresh-sender-demo": {"user_id": 2, "key_thumbprint": "device-key-thumbprint-demo", "active": True},
}
REFRESH_SENDER_DB = copy.deepcopy(REFRESH_SENDER_DEFAULTS)
UPLOAD_MIME_SIGNATURES = {
    "image/png": {"extension": ".png", "signature": b"\x89PNG\r\n\x1a\n"},
    "image/jpeg": {"extension": ".jpg", "signature": b"\xff\xd8\xff"},
}
PASSWORD_HASH_DB: dict[str, str] = {}
DEVICE_APPROVAL_DEFAULTS = {
    "device-approval-demo": {"user_id": 2, "approved": False},
}
DEVICE_APPROVAL_DB = copy.deepcopy(DEVICE_APPROVAL_DEFAULTS)
EXPECTED_DPOP_METHOD = "GET"
EXPECTED_DPOP_URL = "https://api.keensafe.local/api/v1/account"
WEBAUTHN_COUNTER_DEFAULTS = {"credential-demo-user-2": 5}
WEBAUTHN_COUNTER_DB = copy.deepcopy(WEBAUTHN_COUNTER_DEFAULTS)
SAML_EXPECTED_NAMEID_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
PROXY_IDENTITY_SECRET = "trusted-proxy-identity-demo-secret"
PROXY_IDENTITIES = {"admin": 1, "burak": 2}
OAUTH_RESPONSE_ISSUERS = {"oauth-issuer-code-demo": "https://issuer-a.keensafe.local"}
SUPPORT_MESSAGES_DEFAULTS = {"vulnerable": "", "secure": ""}
SUPPORT_MESSAGES_DB = copy.deepcopy(SUPPORT_MESSAGES_DEFAULTS)
MFA_PUSH_DEFAULTS = {
    "mfa-push-demo": {"expected_number": "42", "approved": False},
}
MFA_PUSH_DB = copy.deepcopy(MFA_PUSH_DEFAULTS)
HSTS_MAX_AGE_SECONDS = 31_536_000
ACCOUNT_AUTH_DEFAULTS = {1: {"enabled": False}, 2: {"enabled": True}}
ACCOUNT_AUTH_DB = copy.deepcopy(ACCOUNT_AUTH_DEFAULTS)
OAUTH_ROPC_CREDENTIALS = {"burak": "legacy-password-demo"}
CAPTCHA_LOGIN_CREDENTIALS = {"burak": "captcha-password-demo"}
CAPTCHA_TOKEN_DEFAULTS = {"captcha-demo-valid": {"used": False}}
CAPTCHA_TOKEN_DB = copy.deepcopy(CAPTCHA_TOKEN_DEFAULTS)
DPoP_ATH_ACCESS_TOKEN = "dpop-access-token-demo"
DPoP_EXPECTED_ATH = base64.urlsafe_b64encode(
    hashlib.sha256(DPoP_ATH_ACCESS_TOKEN.encode()).digest()
).rstrip(b"=").decode()


@app.post("/api/v1/auth/mfa/login/vulnerable")
def mfa_login_vulnerable(payload: MfaLoginRequest):
    user = next((row for row in USERS_DB.values() if row["username"] == payload.username), None)
    if not user or SESSION_LOGIN_PASSWORDS.get(payload.username) != payload.password:
        raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")
    if payload.skip_mfa:
        return {"status": "authenticated", "user_id": user["id"], "warning": "İstek MFA adımını atladı."}
    if MFA_CODE_USER_BINDINGS.get(payload.mfa_code or "") == user["id"]:
        return {"status": "authenticated", "user_id": user["id"]}
    raise HTTPException(status_code=401, detail="MFA doğrulaması gerekli.")


@app.post("/api/v1/auth/mfa/login/secure")
def mfa_login_secure(payload: MfaLoginRequest):
    user = next((row for row in USERS_DB.values() if row["username"] == payload.username), None)
    if not user or SESSION_LOGIN_PASSWORDS.get(payload.username) != payload.password:
        raise HTTPException(status_code=401, detail="Geçersiz kullanıcı veya parola.")
    # Ignore skip_mfa; every account configured for MFA must provide its bound code.
    if MFA_CODE_USER_BINDINGS.get(payload.mfa_code or "") != user["id"]:
        raise HTTPException(status_code=401, detail="MFA doğrulaması gerekli.")
    return {"status": "authenticated", "user_id": user["id"]}


@app.post("/api/v1/auth/accounts/link/vulnerable")
def account_link_vulnerable(
    payload: AccountLinkRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
):
    caller_id = _parse_demo_user_id(x_authorization)
    if caller_id != payload.user_id:
        raise HTTPException(status_code=403, detail="Yalnızca kendi hesabınızı bağlayabilirsiniz.")
    linked = {"user_id": caller_id, "provider": payload.provider, "provider_subject": payload.provider_subject}
    LINKED_PROVIDER_ACCOUNTS.append(linked)
    return {"status": "linked", "account": linked, "warning": "Harici hesap sahipliği doğrulanmadı."}


@app.post("/api/v1/auth/accounts/link/secure")
def account_link_secure(
    payload: AccountLinkRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
):
    caller_id = _parse_demo_user_id(x_authorization)
    if caller_id != payload.user_id:
        raise HTTPException(status_code=403, detail="Yalnızca kendi hesabınızı bağlayabilirsiniz.")
    if (
        caller_id in ACCOUNT_LINK_CODE_USED
        or not payload.verification_code
        or not hmac.compare_digest(payload.verification_code, ACCOUNT_LINK_VERIFICATION_CODE)
    ):
        raise HTTPException(status_code=403, detail="Harici hesap sahipliği doğrulanamadı.")
    ACCOUNT_LINK_CODE_USED.add(caller_id)
    linked = {"user_id": caller_id, "provider": payload.provider, "provider_subject": payload.provider_subject}
    LINKED_PROVIDER_ACCOUNTS.append(linked)
    return {"status": "linked", "account": linked}


@app.post("/api/v1/jwt/token-type/verify/vulnerable")
def jwt_token_type_vulnerable(payload: TokenRequest):
    try:
        claims = jwt.decode(payload.token, WEAK_SECRET, algorithms=["HS256"])
        return {"status": "authenticated", "sub": claims.get("sub"), "warning": "Token türü access token olarak doğrulanmadı."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token.")


@app.post("/api/v1/jwt/token-type/verify/secure")
def jwt_token_type_secure(payload: TokenRequest):
    try:
        claims = jwt.decode(payload.token, WEAK_SECRET, algorithms=["HS256"])
        if claims.get("token_use") != "access_token":
            raise HTTPException(status_code=401, detail="Access token gerekli.")
        return {"status": "authenticated", "sub": claims.get("sub")}
    except HTTPException:
        raise
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token.")


@app.post("/api/v1/oauth/client-token/vulnerable")
def oauth_client_token_vulnerable(payload: OAuthClientTokenRequest):
    if payload.client_id not in OAUTH_CLIENT_CREDENTIALS:
        raise HTTPException(status_code=401, detail="Bilinmeyen OAuth client.")
    return {"status": "issued", "access_token": f"vuln-client-token-for-{payload.client_id}", "warning": "Client secret doğrulanmadı."}


@app.post("/api/v1/oauth/client-token/secure")
def oauth_client_token_secure(payload: OAuthClientTokenRequest):
    expected_secret = OAUTH_CLIENT_CREDENTIALS.get(payload.client_id)
    if not expected_secret or not payload.client_secret or not hmac.compare_digest(payload.client_secret, expected_secret):
        raise HTTPException(status_code=401, detail="OAuth client kimliği doğrulanamadı.")
    return {"status": "issued", "access_token": f"secure-client-token-for-{payload.client_id}"}


@app.post("/api/v1/saml/audience/vulnerable")
def saml_audience_vulnerable(payload: SamlAudienceProbe):
    if not payload.signature_valid:
        raise HTTPException(status_code=401, detail="SAML imzası geçersiz.")
    return {"status": "authenticated", "subject": payload.subject, "warning": "Audience restriction kontrol edilmedi."}


@app.post("/api/v1/saml/audience/secure")
def saml_audience_secure(payload: SamlAudienceProbe):
    if not payload.signature_valid or payload.audience != EXPECTED_SAML_AUDIENCE:
        raise HTTPException(status_code=401, detail="SAML audience veya imza geçersiz.")
    return {"status": "authenticated", "subject": payload.subject}


@app.post("/api/v1/saml/replay/vulnerable")
def saml_replay_vulnerable(payload: SamlReplayProbe):
    if not payload.signature_valid:
        raise HTTPException(status_code=401, detail="SAML assertion imzası geçersiz.")
    return {"status": "authenticated", "assertion_id": payload.assertion_id, "warning": "Assertion tekrar kullanılabilir."}


@app.post("/api/v1/saml/replay/secure")
def saml_replay_secure(payload: SamlReplayProbe):
    if not payload.signature_valid or not payload.assertion_id:
        raise HTTPException(status_code=401, detail="SAML assertion geçersiz.")
    if payload.assertion_id in PROCESSED_SAML_ASSERTION_IDS:
        raise HTTPException(status_code=409, detail="SAML assertion daha önce kullanıldı.")
    PROCESSED_SAML_ASSERTION_IDS.add(payload.assertion_id)
    return {"status": "authenticated", "assertion_id": payload.assertion_id}


@app.post("/api/v1/api-keys/expiry/vulnerable")
def api_key_expiry_vulnerable(payload: ApiKeyExpiryProbe):
    if payload.api_key not in API_KEY_EXPIRY_DB:
        raise HTTPException(status_code=401, detail="Bilinmeyen API key.")
    return {"status": "authorized", "warning": "API key expiry zamanı kontrol edilmedi."}


@app.post("/api/v1/api-keys/expiry/secure")
def api_key_expiry_secure(payload: ApiKeyExpiryProbe):
    expires_at = API_KEY_EXPIRY_DB.get(payload.api_key)
    if expires_at is None or expires_at <= int(time.time()):
        raise HTTPException(status_code=401, detail="API key süresi dolmuş veya geçersiz.")
    return {"status": "authorized"}


@app.post("/api/v1/orders/discounts/vulnerable")
def order_discounts_vulnerable(payload: DiscountCheckoutRequest):
    if not payload.discount_codes or any(code not in DISCOUNT_VALUES for code in payload.discount_codes):
        raise HTTPException(status_code=400, detail="Geçersiz indirim kodu.")
    total_discount = sum(DISCOUNT_VALUES[code] for code in payload.discount_codes)
    return {"status": "accepted", "discount_percent": total_discount, "warning": "Aynı indirim birden çok kez kullanılabilir."}


@app.post("/api/v1/orders/discounts/secure")
def order_discounts_secure(payload: DiscountCheckoutRequest):
    if len(payload.discount_codes) != 1 or payload.discount_codes[0] not in DISCOUNT_VALUES:
        raise HTTPException(status_code=400, detail="Sipariş başına tek geçerli indirim kodu kullanılabilir.")
    code = payload.discount_codes[0]
    return {"status": "accepted", "discount_percent": DISCOUNT_VALUES[code]}


@app.post("/api/v1/orders/price/vulnerable")
def order_price_vulnerable(payload: PriceCheckoutRequest):
    if payload.quantity < 1 or payload.unit_price <= 0:
        raise HTTPException(status_code=400, detail="Geçersiz ürün miktarı veya fiyat.")
    return {
        "status": "charged",
        "product_id": payload.product_id,
        "total": round(payload.unit_price * payload.quantity, 2),
        "warning": "İstemciden gelen birim fiyat kullanıldı.",
    }


@app.post("/api/v1/orders/price/secure")
def order_price_secure(payload: PriceCheckoutRequest):
    catalog_price = PRODUCT_PRICES.get(payload.product_id)
    if payload.quantity < 1 or catalog_price is None:
        raise HTTPException(status_code=400, detail="Geçersiz ürün veya miktar.")
    return {
        "status": "charged",
        "product_id": payload.product_id,
        "total": round(catalog_price * payload.quantity, 2),
    }


@app.post("/api/v1/referrals/claim/vulnerable")
def referral_claim_vulnerable(payload: ReferralClaimRequest):
    REFERRAL_CLAIMS.add(payload.new_user_id)
    return {"status": "claimed", "referrer_id": payload.referrer_id, "new_user_id": payload.new_user_id, "bonus": 10, "warning": "Self-referral/duplicate claim kontrol edilmedi."}


@app.post("/api/v1/referrals/claim/secure")
def referral_claim_secure(payload: ReferralClaimRequest):
    if payload.referrer_id == payload.new_user_id:
        raise HTTPException(status_code=400, detail="Kendi davet kodunuz kullanılamaz.")
    if payload.new_user_id in REFERRAL_CLAIMS:
        raise HTTPException(status_code=409, detail="Bu hesap için bonus zaten kullanıldı.")
    REFERRAL_CLAIMS.add(payload.new_user_id)
    return {"status": "claimed", "referrer_id": payload.referrer_id, "new_user_id": payload.new_user_id, "bonus": 10}


@app.post("/api/v1/jwt/nbf/verify/vulnerable")
def jwt_nbf_vulnerable(payload: TokenRequest):
    try:
        claims = jwt.decode(
            payload.token,
            WEAK_SECRET,
            algorithms=["HS256"],
            options={"verify_nbf": False, "verify_aud": False},
        )
        return {"status": "success", "data": claims, "warning": "nbf claim'i denetlenmedi."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token.")


@app.post("/api/v1/jwt/nbf/verify/secure")
def jwt_nbf_secure(payload: TokenRequest):
    try:
        claims = jwt.decode(payload.token, WEAK_SECRET, algorithms=["HS256"])
        return {"status": "success", "data": claims}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz veya henüz geçerli olmayan token.")


@app.post("/api/v1/jwt/max-age/verify/vulnerable")
def jwt_max_age_vulnerable(payload: TokenRequest):
    try:
        claims = jwt.decode(payload.token, WEAK_SECRET, algorithms=["HS256"])
        return {"status": "success", "data": claims, "warning": "Token maksimum yaşı kontrol edilmedi."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token.")


@app.post("/api/v1/jwt/max-age/verify/secure")
def jwt_max_age_secure(payload: TokenRequest):
    try:
        claims = jwt.decode(
            payload.token,
            WEAK_SECRET,
            algorithms=["HS256"],
            options={"require": ["iat", "exp"]},
        )
        issued_at = claims["iat"]
        if not isinstance(issued_at, (int, float)) or time.time() - issued_at > 300:
            raise HTTPException(status_code=401, detail="Token beş dakikadan eski.")
        return {"status": "success", "data": claims}
    except HTTPException:
        raise
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token veya iat claim'i.")


@app.post("/api/v1/oidc/id-token/vulnerable")
def oidc_nonce_vulnerable(payload: TokenRequest):
    try:
        claims = jwt.decode(payload.token, WEAK_SECRET, algorithms=["HS256"])
        return {"status": "authenticated", "sub": claims.get("sub"), "warning": "OIDC nonce doğrulanmadı."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz ID token.")


@app.post("/api/v1/oidc/id-token/secure")
def oidc_nonce_secure(payload: TokenRequest):
    global OIDC_NONCE_USED
    try:
        claims = jwt.decode(
            payload.token,
            WEAK_SECRET,
            algorithms=["HS256"],
            options={"require": ["exp", "sub", "nonce"]},
        )
        if (
            OIDC_NONCE_USED
            or not isinstance(claims["nonce"], str)
            or not hmac.compare_digest(claims["nonce"], EXPECTED_OIDC_NONCE)
        ):
            raise HTTPException(status_code=401, detail="OIDC nonce eksik, geçersiz veya kullanılmış.")
        OIDC_NONCE_USED = True
        return {"status": "authenticated", "sub": claims["sub"]}
    except HTTPException:
        raise
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz ID token.")


@app.post("/api/v1/oauth/redirect/validate/vulnerable")
def oauth_redirect_validate_vulnerable(payload: OAuthRedirectUriRequest):
    if not payload.redirect_uri.startswith(ALLOWED_OAUTH_REDIRECT_URI):
        raise HTTPException(status_code=400, detail="Redirect URI kabul edilmedi.")
    return {"status": "accepted", "redirect_uri": payload.redirect_uri, "warning": "Prefix karşılaştırması kullanıldı."}


@app.post("/api/v1/oauth/redirect/validate/secure")
def oauth_redirect_validate_secure(payload: OAuthRedirectUriRequest):
    if payload.redirect_uri != ALLOWED_OAUTH_REDIRECT_URI:
        raise HTTPException(status_code=400, detail="Redirect URI allowlist ile eşleşmiyor.")
    return {"status": "accepted", "redirect_uri": payload.redirect_uri}


@app.post("/api/v1/saml/assertion/vulnerable")
def saml_assertion_vulnerable(payload: SamlAssertionProbe):
    if not payload.signature_valid:
        raise HTTPException(status_code=401, detail="SAML imzası geçersiz.")
    # Vulnerability: the authenticated subject is taken from a different, unsigned assertion.
    return {"status": "authenticated", "subject": payload.assertion_subject, "warning": "İmzalı subject ile assertion bağlanmadı."}


@app.post("/api/v1/saml/assertion/secure")
def saml_assertion_secure(payload: SamlAssertionProbe):
    if not payload.signature_valid or payload.assertion_subject != payload.signed_subject:
        raise HTTPException(status_code=401, detail="İmza ve assertion subject eşleşmiyor.")
    return {"status": "authenticated", "subject": payload.signed_subject}


@app.post("/api/v1/ws/message/vulnerable")
def websocket_message_vulnerable(
    payload: WebSocketMessageProbe,
    authorization: str = Header(..., alias="Authorization"),
):
    caller_id = _parse_demo_user_id(authorization)
    return {
        "status": "accepted",
        "actor_id": caller_id,
        "room_id": payload.room_id,
        "action": payload.action,
        "warning": "Mesaj eylemi ve oda yetkisi doğrulanmadı.",
    }


@app.post("/api/v1/ws/message/secure")
def websocket_message_secure(
    payload: WebSocketMessageProbe,
    authorization: str = Header(..., alias="Authorization"),
):
    caller_id = _parse_demo_user_id(authorization)
    if WEBSOCKET_ROOM_OWNERS.get(payload.room_id) != caller_id:
        raise HTTPException(status_code=403, detail="Bu WebSocket odasına erişim yok.")
    if payload.action != "read" and USERS_DB[caller_id]["role"] != "admin":
        raise HTTPException(status_code=403, detail="Bu WebSocket eylemi için yetki yok.")
    return {"status": "accepted", "actor_id": caller_id, "room_id": payload.room_id, "action": payload.action}


@app.post("/api/v1/api-keys/action/vulnerable")
def api_key_action_vulnerable(payload: ApiKeyScopeProbe):
    if payload.api_key not in API_KEY_SCOPE_MAP:
        raise HTTPException(status_code=401, detail="Geçersiz API key.")
    return {"status": "accepted", "action": payload.action, "warning": "API key scope kontrol edilmedi."}


@app.post("/api/v1/api-keys/action/secure")
def api_key_action_secure(payload: ApiKeyScopeProbe):
    scopes = API_KEY_SCOPE_MAP.get(payload.api_key)
    if scopes is None:
        raise HTTPException(status_code=401, detail="Geçersiz API key.")
    if payload.action not in scopes:
        raise HTTPException(status_code=403, detail="API key bu eylem için scope içermiyor.")
    return {"status": "accepted", "action": payload.action}


@app.get("/api/v1/cache/profile/vulnerable")
def cache_profile_vulnerable(request: Request):
    cache_key = "/api/v1/cache/profile"
    if cache_key not in VULNERABLE_CACHE:
        host = request.headers.get("x-forwarded-host", "api.keensafe.local")
        VULNERABLE_CACHE[cache_key] = f"https://{host}/profile"
    return {"status": "cached", "profile_link": VULNERABLE_CACHE[cache_key]}


@app.get("/api/v1/cache/profile/secure")
def cache_profile_secure():
    return {"status": "cached", "profile_link": "https://api.keensafe.local/profile"}


@app.post("/api/v1/http/framing/vulnerable")
def http_framing_vulnerable(payload: HttpFramingProbe):
    if payload.content_length < 0 or not payload.transfer_encoding:
        raise HTTPException(status_code=400, detail="Framing bilgisi eksik.")
    # Simulates a front-end/back-end parser disagreement without opening a raw HTTP socket.
    return {"status": "accepted", "content_length": payload.content_length, "transfer_encoding": payload.transfer_encoding, "warning": "Çelişen framing bilgileri kabul edildi."}


@app.post("/api/v1/http/framing/secure")
def http_framing_secure(payload: HttpFramingProbe):
    if payload.content_length >= 0 and payload.transfer_encoding.strip():
        raise HTTPException(status_code=400, detail="Content-Length ve Transfer-Encoding birlikte kullanılamaz.")
    return {"status": "accepted"}


@app.api_route("/api/v1/http/trace/vulnerable", methods=["TRACE"])
def http_trace_vulnerable(request: Request):
    return {"method": "TRACE", "echoed_headers": dict(request.headers), "warning": "TRACE isteği yansıtıldı."}


@app.api_route("/api/v1/http/trace/secure", methods=["TRACE"])
def http_trace_secure():
    raise HTTPException(status_code=405, detail="TRACE metodu devre dışı.")


@app.post("/api/v1/auth/reset/for-user/vulnerable")
def reset_for_user_vulnerable(payload: ResetForUserRequest):
    token_record = RESET_TOKEN_DB.get(payload.token)
    if not token_record or payload.user_id not in USERS_DB:
        raise HTTPException(status_code=400, detail="Geçersiz reset isteği.")
    # Vulnerability: possession of any reset token is enough to target another account.
    RESET_TARGET_STATUS[payload.user_id] = "reset accepted"
    return {"status": "accepted", "user_id": payload.user_id, "warning": "Token hedef hesaba bağlanmadı."}


@app.post("/api/v1/auth/reset/for-user/secure")
def reset_for_user_secure(payload: ResetForUserRequest):
    token_record = RESET_TOKEN_DB.get(payload.token)
    if not token_record or payload.user_id not in USERS_DB:
        raise HTTPException(status_code=400, detail="Geçersiz reset isteği.")
    target_email = EMAILS_BY_USER.get(payload.user_id, "").casefold()
    if (
        token_record["email"].casefold() != target_email
        or token_record["expires_at"] <= int(time.time())
        or token_record["used"]
    ):
        raise HTTPException(status_code=403, detail="Reset token bu hesaba ait değil veya kullanılmış.")
    token_record["used"] = True
    RESET_TARGET_STATUS[payload.user_id] = "reset accepted"
    return {"status": "accepted", "user_id": payload.user_id}


@app.post("/api/v1/oauth/refresh/vulnerable")
def oauth_refresh_vulnerable(payload: RefreshTokenProbe):
    if payload.refresh_token not in REFRESH_TOKEN_CLIENT_BINDINGS:
        raise HTTPException(status_code=401, detail="Geçersiz refresh token.")
    return {"status": "refreshed", "client_id": payload.client_id, "warning": "Refresh token client'a bağlanmadı."}


@app.post("/api/v1/oauth/refresh/secure")
def oauth_refresh_secure(payload: RefreshTokenProbe):
    bound_client = REFRESH_TOKEN_CLIENT_BINDINGS.get(payload.refresh_token)
    if not bound_client or not hmac.compare_digest(bound_client, payload.client_id):
        raise HTTPException(status_code=401, detail="Refresh token bu OAuth client'a ait değil.")
    return {"status": "refreshed", "client_id": bound_client}


@app.post("/api/v1/jwt/jku/verify/vulnerable")
def jwt_jku_vulnerable(payload: TokenRequest):
    try:
        header = jwt.get_unverified_header(payload.token)
        # The lab maps jku URLs to in-memory keys; it never makes an outbound request.
        key = JWT_JKU_ALLOWED_MAP.get(header.get("jku", ""))
        if not key:
            raise jwt.InvalidTokenError("Unknown jku")
        claims = jwt.decode(payload.token, key, algorithms=["HS256"])
        return {"status": "success", "data": claims, "warning": "jku kaynağı allowlist dışında kabul edildi."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz JWT key source.")


@app.post("/api/v1/jwt/jku/verify/secure")
def jwt_jku_secure(payload: TokenRequest):
    try:
        header = jwt.get_unverified_header(payload.token)
        if header.get("jku") is not None:
            raise HTTPException(status_code=401, detail="Harici jku header'ına izin verilmiyor.")
        claims = jwt.decode(payload.token, WEAK_SECRET, algorithms=["HS256"])
        return {"status": "success", "data": claims}
    except HTTPException:
        raise
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz JWT.")


@app.post("/api/v1/saml/destination/vulnerable")
def saml_destination_vulnerable(payload: SamlDestinationProbe):
    if not payload.signature_valid:
        raise HTTPException(status_code=401, detail="SAML imzası geçersiz.")
    return {"status": "authenticated", "subject": payload.subject, "warning": "Destination kontrol edilmedi."}


@app.post("/api/v1/saml/destination/secure")
def saml_destination_secure(payload: SamlDestinationProbe):
    if not payload.signature_valid or payload.destination != EXPECTED_SAML_DESTINATION:
        raise HTTPException(status_code=401, detail="SAML destination veya imza geçersiz.")
    return {"status": "authenticated", "subject": payload.subject}


@app.post("/api/v1/json/duplicate-keys/vulnerable")
async def duplicate_json_keys_vulnerable(request: Request):
    raw_body = await request.body()
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Geçerli JSON gerekli.")
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="JSON nesnesi gerekli.")
    return {"status": "accepted", "data": parsed, "warning": "Yinelenen JSON anahtarları ayıklanmadı."}


@app.post("/api/v1/json/duplicate-keys/secure")
async def duplicate_json_keys_secure(request: Request):
    raw_body = await request.body()

    def reject_duplicate_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    try:
        parsed = json.loads(raw_body.decode("utf-8"), object_pairs_hook=reject_duplicate_pairs)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        raise HTTPException(status_code=400, detail="Geçersiz JSON veya yinelenen anahtar.")
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="JSON nesnesi gerekli.")
    return {"status": "accepted", "data": parsed}


@app.post("/api/v1/archive/extract/vulnerable")
def archive_extract_vulnerable(payload: ArchiveExtractProbe):
    archive_root = "uploads/extracted"
    target_path = posixpath.normpath(posixpath.join(archive_root, payload.entry_name.replace("\\", "/")))
    # Simulate the target path only; this lab endpoint does not write archive contents to disk.
    return {"status": "extracted", "target_path": target_path, "warning": "Archive entry root sınırlandırılmadı."}


@app.post("/api/v1/archive/extract/secure")
def archive_extract_secure(payload: ArchiveExtractProbe):
    entry_name = payload.entry_name.replace("\\", "/")
    parts = entry_name.split("/")
    if entry_name.startswith("/") or any(part in {"..", ""} for part in parts) or (parts and ":" in parts[0]):
        raise HTTPException(status_code=400, detail="Archive entry güvenli dizin dışına çıkıyor.")
    target_path = posixpath.normpath(posixpath.join("uploads/extracted", entry_name))
    return {"status": "extracted", "target_path": target_path}


@app.post("/api/v1/webhooks/action/vulnerable")
async def webhook_action_vulnerable(
    request: Request,
    x_webhook_signature: str = Header(default="", alias="X-Webhook-Signature"),
):
    raw_body = await request.body()
    expected = "sha256=" + hmac.new(WEBHOOK_ACTION_SECRET.encode(), raw_body, hashlib.sha256).hexdigest()
    if not x_webhook_signature or not hmac.compare_digest(x_webhook_signature, expected):
        raise HTTPException(status_code=401, detail="Webhook imzası geçersiz.")
    body = await _read_json_object(request)
    return {"status": "processed", "event_type": body.get("event_type"), "warning": "Webhook event type yetkisi denetlenmedi."}


@app.post("/api/v1/webhooks/action/secure")
async def webhook_action_secure(
    request: Request,
    x_webhook_signature: str = Header(default="", alias="X-Webhook-Signature"),
):
    raw_body = await request.body()
    expected = "sha256=" + hmac.new(WEBHOOK_ACTION_SECRET.encode(), raw_body, hashlib.sha256).hexdigest()
    if not x_webhook_signature or not hmac.compare_digest(x_webhook_signature, expected):
        raise HTTPException(status_code=401, detail="Webhook imzası geçersiz.")
    body = await _read_json_object(request)
    if body.get("event_type") not in ALLOWED_WEBHOOK_EVENT_TYPES:
        raise HTTPException(status_code=403, detail="Webhook event type izinli değil.")
    return {"status": "processed", "event_type": body["event_type"]}


@app.post("/api/v1/storage/object/vulnerable")
def storage_object_vulnerable(payload: StorageObjectProbe):
    STORAGE_OBJECTS[payload.object_key] = payload.acl
    return {
        "status": "stored",
        "object_key": payload.object_key,
        "acl": payload.acl,
        "public_url": f"https://storage.keensafe.local/{payload.object_key}" if payload.acl == "public-read" else None,
        "warning": "İstemci ACL değeri kabul edildi.",
    }


@app.post("/api/v1/storage/object/secure")
def storage_object_secure(payload: StorageObjectProbe):
    if not payload.object_key or payload.acl not in {"private", "authenticated-read"}:
        raise HTTPException(status_code=400, detail="Public ACL kabul edilmiyor.")
    STORAGE_OBJECTS[payload.object_key] = "private"
    return {"status": "stored", "object_key": payload.object_key, "acl": "private"}


@app.post("/api/v1/auth/register/username/vulnerable")
def username_register_vulnerable(payload: UsernameRegistrationProbe):
    if payload.username in REGISTERED_USERNAMES:
        raise HTTPException(status_code=409, detail="Kullanıcı adı zaten kayıtlı.")
    REGISTERED_USERNAMES.add(payload.username)
    return {"status": "registered", "username": payload.username, "warning": "Görsel olarak benzer Unicode adları kabul edildi."}


@app.post("/api/v1/auth/register/username/secure")
def username_register_secure(payload: UsernameRegistrationProbe):
    if not payload.username.isascii() or not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", payload.username):
        raise HTTPException(status_code=400, detail="Kullanıcı adı ASCII allowlist biçimine uymuyor.")
    canonical = payload.username.casefold()
    if canonical in {name.casefold() for name in REGISTERED_USERNAMES}:
        raise HTTPException(status_code=409, detail="Kullanıcı adı zaten kayıtlı.")
    REGISTERED_USERNAMES.add(payload.username)
    return {"status": "registered", "username": payload.username}


@app.post("/api/v1/requests/gzip/vulnerable")
async def gzip_request_vulnerable(request: Request):
    raw_body = await request.body()
    try:
        expanded = gzip.decompress(raw_body)
    except (OSError, EOFError):
        raise HTTPException(status_code=400, detail="Geçersiz gzip gövdesi.")
    return {"status": "accepted", "compressed_bytes": len(raw_body), "expanded_bytes": len(expanded), "warning": "Decompression boyutu sınırlanmadı."}


@app.post("/api/v1/requests/gzip/secure")
async def gzip_request_secure(request: Request):
    raw_body = await request.body()
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        expanded = decompressor.decompress(raw_body, 65537)
        if len(expanded) > 65536 or decompressor.unconsumed_tail:
            raise HTTPException(status_code=413, detail="Decompressed request 64 KiB sınırını aşıyor.")
        if not decompressor.eof:
            raise HTTPException(status_code=400, detail="Gzip gövdesi tamamlanmamış.")
        expanded += decompressor.flush()
    except zlib.error:
        raise HTTPException(status_code=400, detail="Geçersiz gzip gövdesi.")
    if len(expanded) > 65536:
        raise HTTPException(status_code=413, detail="Decompressed request 64 KiB sınırını aşıyor.")
    return {"status": "accepted", "compressed_bytes": len(raw_body), "expanded_bytes": len(expanded)}


@app.post("/api/v1/jwt/critical/vulnerable")
def jwt_critical_vulnerable(payload: TokenRequest):
    try:
        claims = jwt.decode(payload.token, WEAK_SECRET, algorithms=["HS256"])
        return {"status": "success", "data": claims, "warning": "Bilinmeyen crit header uzantısı işlenmedi."}
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token.")


@app.post("/api/v1/jwt/critical/secure")
def jwt_critical_secure(payload: TokenRequest):
    try:
        header = jwt.get_unverified_header(payload.token)
        if header.get("crit"):
            raise HTTPException(status_code=401, detail="İşlenmeyen JWT critical header kabul edilmedi.")
        claims = jwt.decode(payload.token, WEAK_SECRET, algorithms=["HS256"])
        return {"status": "success", "data": claims}
    except HTTPException:
        raise
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Geçersiz token.")


@app.get("/api/v1/session/cookie-domain/vulnerable")
def session_cookie_domain_vulnerable():
    response = JSONResponse(content={"status": "ok"})
    response.headers["Set-Cookie"] = (
        "session=domain-demo; Domain=.keensafe.local; Path=/; Secure; HttpOnly; SameSite=Lax"
    )
    return response


@app.get("/api/v1/session/cookie-domain/secure")
def session_cookie_domain_secure():
    response = JSONResponse(content={"status": "ok"})
    response.set_cookie(
        key="session",
        value="host-only-demo",
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )
    return response


@app.post("/api/v1/graphql/fragments/vulnerable")
def graphql_fragments_vulnerable(payload: GraphQLFragmentProbe):
    operation = payload.query.split("fragment ", 1)[0]
    operation_depth = operation.count("{")
    if operation_depth > 3:
        raise HTTPException(status_code=400, detail="Operation depth sınırı aşıldı.")
    return {
        "status": "accepted",
        "operation_depth": operation_depth,
        "warning": "Fragment tanımlarının genişletilmiş derinliği ölçülmedi.",
    }


@app.post("/api/v1/graphql/fragments/secure")
def graphql_fragments_secure(payload: GraphQLFragmentProbe):
    expanded_depth = payload.query.count("{")
    if expanded_depth > 3:
        raise HTTPException(status_code=400, detail="Fragment dahil sorgu derinliği 3 sınırını aşıyor.")
    return {"status": "accepted", "expanded_depth": expanded_depth}


@app.post("/api/v1/ws/rate/vulnerable")
def websocket_rate_vulnerable(
    payload: WebSocketRateProbe,
    authorization: str = Header(..., alias="Authorization"),
):
    caller_id = _parse_demo_user_id(authorization)
    WS_EVENT_COUNTS[caller_id] = WS_EVENT_COUNTS.get(caller_id, 0) + 1
    return {"status": "accepted", "user_id": caller_id, "count": WS_EVENT_COUNTS[caller_id], "warning": "Mesaj hız limiti uygulanmadı."}


@app.post("/api/v1/ws/rate/secure")
def websocket_rate_secure(
    payload: WebSocketRateProbe,
    authorization: str = Header(..., alias="Authorization"),
):
    caller_id = _parse_demo_user_id(authorization)
    count = WS_EVENT_COUNTS.get(caller_id, 0) + 1
    if count > WS_EVENT_RATE_MAX:
        raise HTTPException(status_code=429, detail="WebSocket mesaj limiti aşıldı.")
    WS_EVENT_COUNTS[caller_id] = count
    return {"status": "accepted", "user_id": caller_id, "count": count}


@app.post("/api/v1/webhooks/tenant/vulnerable")
async def webhook_tenant_vulnerable(
    request: Request,
    x_webhook_tenant: int = Header(..., alias="X-Webhook-Tenant"),
    x_webhook_signature: str = Header(default="", alias="X-Webhook-Signature"),
):
    secret = WEBHOOK_TENANT_SECRETS.get(x_webhook_tenant)
    raw_body = await request.body()
    expected = "sha256=" + hmac.new((secret or "").encode(), raw_body, hashlib.sha256).hexdigest()
    if not secret or not x_webhook_signature or not hmac.compare_digest(x_webhook_signature, expected):
        raise HTTPException(status_code=401, detail="Webhook imzası geçersiz.")
    body = await _read_json_object(request)
    return {"status": "accepted", "tenant_id": body.get("tenant_id"), "warning": "İmza tenant'ı ile body tenant'ı eşleştirilmedi."}


@app.post("/api/v1/webhooks/tenant/secure")
async def webhook_tenant_secure(
    request: Request,
    x_webhook_tenant: int = Header(..., alias="X-Webhook-Tenant"),
    x_webhook_signature: str = Header(default="", alias="X-Webhook-Signature"),
):
    secret = WEBHOOK_TENANT_SECRETS.get(x_webhook_tenant)
    raw_body = await request.body()
    expected = "sha256=" + hmac.new((secret or "").encode(), raw_body, hashlib.sha256).hexdigest()
    if not secret or not x_webhook_signature or not hmac.compare_digest(x_webhook_signature, expected):
        raise HTTPException(status_code=401, detail="Webhook imzası geçersiz.")
    body = await _read_json_object(request)
    if body.get("tenant_id") != x_webhook_tenant:
        raise HTTPException(status_code=403, detail="Webhook tenant bilgisi imza tenant'ı ile uyuşmuyor.")
    return {"status": "accepted", "tenant_id": x_webhook_tenant}


@app.post("/api/v1/oauth/device/poll/vulnerable")
def oauth_device_poll_vulnerable(payload: OAuthDevicePollRequest):
    if payload.device_code not in OAUTH_DEVICE_CODE_DB:
        raise HTTPException(status_code=400, detail="Geçersiz device code.")
    return {"status": "pending", "warning": "Polling interval uygulanmadı."}


@app.post("/api/v1/oauth/device/poll/secure")
def oauth_device_poll_secure(payload: OAuthDevicePollRequest):
    device = OAUTH_DEVICE_CODE_DB.get(payload.device_code)
    if not device:
        raise HTTPException(status_code=400, detail="Geçersiz device code.")
    now = time.time()
    if now - device["last_poll_at"] < 5:
        raise HTTPException(status_code=429, detail="Device authorization polling çok sık.")
    device["last_poll_at"] = now
    return {"status": "pending", "interval_seconds": 5}


@app.post("/api/v1/saml/response-binding/vulnerable")
def saml_response_binding_vulnerable(payload: SamlResponseBindingProbe):
    if not payload.signature_valid:
        raise HTTPException(status_code=401, detail="SAML imzası geçersiz.")
    return {"status": "authenticated", "in_response_to": payload.in_response_to, "warning": "Başlatılan AuthnRequest ile eşleştirilmedi."}


@app.post("/api/v1/saml/response-binding/secure")
def saml_response_binding_secure(payload: SamlResponseBindingProbe):
    request_record = SAML_REQUEST_ID_DB.get(payload.in_response_to)
    if not payload.signature_valid or request_record is None or request_record:
        raise HTTPException(status_code=401, detail="SAML response eşleşmiyor veya tekrar kullanıldı.")
    SAML_REQUEST_ID_DB[payload.in_response_to] = True
    return {"status": "authenticated", "in_response_to": payload.in_response_to}


@app.post("/api/v1/auth/magic-link/vulnerable")
def magic_link_vulnerable(payload: MagicLinkProbe):
    token_record = MAGIC_LINK_DB.get(payload.token)
    if not token_record:
        raise HTTPException(status_code=401, detail="Geçersiz magic link.")
    # Vulnerability: token purpose is ignored, so a login link can authorize another action.
    return {"status": "accepted", "user_id": token_record["user_id"], "action": payload.action, "warning": "Token amacı doğrulanmadı."}


@app.post("/api/v1/auth/magic-link/secure")
def magic_link_secure(payload: MagicLinkProbe):
    token_record = MAGIC_LINK_DB.get(payload.token)
    if not token_record or token_record["used"] or token_record["purpose"] != payload.action:
        raise HTTPException(status_code=401, detail="Magic link bu işlem için geçersiz veya kullanılmış.")
    token_record["used"] = True
    return {"status": "accepted", "user_id": token_record["user_id"], "action": payload.action}


@app.post("/api/v1/api-keys/environment/vulnerable")
def api_key_environment_vulnerable(payload: ApiKeyEnvironmentProbe):
    if payload.api_key not in API_KEY_ENV_BINDINGS:
        raise HTTPException(status_code=401, detail="Geçersiz API key.")
    return {"status": "authorized", "environment": payload.environment, "warning": "Key environment binding kontrol edilmedi."}


@app.post("/api/v1/api-keys/environment/secure")
def api_key_environment_secure(payload: ApiKeyEnvironmentProbe):
    bound_environment = API_KEY_ENV_BINDINGS.get(payload.api_key)
    if not bound_environment or not hmac.compare_digest(bound_environment, payload.environment):
        raise HTTPException(status_code=403, detail="API key bu environment için yetkili değil.")
    return {"status": "authorized", "environment": bound_environment}


@app.put("/api/v1/users/{target_id}/password-history/vulnerable")
def password_history_vulnerable(
    target_id: int,
    payload: PasswordHistoryRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
):
    caller_id = _parse_demo_user_id(x_authorization)
    if caller_id != target_id or payload.user_id != target_id:
        raise HTTPException(status_code=403, detail="Yalnızca kendi parolanızı değiştirebilirsiniz.")
    PASSWORD_HISTORY_DB.setdefault(target_id, []).append(payload.new_password)
    return {"status": "changed", "warning": "Önceki parolalar yeniden kullanılabilir."}


@app.put("/api/v1/users/{target_id}/password-history/secure")
def password_history_secure(
    target_id: int,
    payload: PasswordHistoryRequest,
    x_authorization: str = Header(..., alias="X-Authorization"),
):
    caller_id = _parse_demo_user_id(x_authorization)
    if caller_id != target_id or payload.user_id != target_id:
        raise HTTPException(status_code=403, detail="Yalnızca kendi parolanızı değiştirebilirsiniz.")
    history = PASSWORD_HISTORY_DB.setdefault(target_id, [])
    if payload.new_password in history:
        raise HTTPException(status_code=400, detail="Son parolalardan biri yeniden kullanılamaz.")
    history.append(payload.new_password)
    PASSWORD_HISTORY_DB[target_id] = history[-5:]
    return {"status": "changed"}


@app.put("/api/v1/users/{target_id}/email/csrf/vulnerable")
def csrf_email_change_vulnerable(
    target_id: int,
    payload: CsrfEmailChangeRequest,
    session_id: str = Cookie(..., alias="session_id"),
):
    if CSRF_SESSION_USERS.get(session_id) != target_id:
        raise HTTPException(status_code=403, detail="Oturum bu kullanıcıya ait değil.")
    if not hmac.compare_digest(payload.csrf_token, CSRF_GLOBAL_TOKEN):
        raise HTTPException(status_code=403, detail="CSRF token geçersiz.")
    CSRF_EMAIL_DB[target_id] = payload.new_email
    return {"status": "updated", "email": payload.new_email, "warning": "Token oturuma bağlı değil."}


@app.put("/api/v1/users/{target_id}/email/csrf/secure")
def csrf_email_change_secure(
    target_id: int,
    payload: CsrfEmailChangeRequest,
    session_id: str = Cookie(..., alias="session_id"),
):
    if CSRF_SESSION_USERS.get(session_id) != target_id:
        raise HTTPException(status_code=403, detail="Oturum bu kullanıcıya ait değil.")
    expected = hmac.new(
        CSRF_SESSION_SECRET.encode(), session_id.encode(), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(payload.csrf_token, expected):
        raise HTTPException(status_code=403, detail="CSRF token oturumla eşleşmiyor.")
    CSRF_EMAIL_DB[target_id] = payload.new_email
    return {"status": "updated", "email": payload.new_email}


@app.post("/api/v1/auth/totp/vulnerable")
def totp_verify_vulnerable(
    payload: TotpVerifyRequest,
    authorization: str = Header(..., alias="Authorization"),
):
    user_id = _parse_demo_user_id(authorization)
    if TOTP_CODE_BINDINGS.get(user_id) != payload.code:
        raise HTTPException(status_code=401, detail="TOTP kodu geçersiz.")
    return {"status": "verified", "user_id": user_id, "warning": "Kod tekrar kullanımına karşı korunmuyor."}


@app.post("/api/v1/auth/totp/secure")
def totp_verify_secure(
    payload: TotpVerifyRequest,
    authorization: str = Header(..., alias="Authorization"),
):
    user_id = _parse_demo_user_id(authorization)
    code_key = (user_id, payload.code)
    if TOTP_CODE_BINDINGS.get(user_id) != payload.code:
        raise HTTPException(status_code=401, detail="TOTP kodu geçersiz.")
    if code_key in TOTP_USED_CODES:
        raise HTTPException(status_code=409, detail="Bu TOTP kodu daha önce kullanıldı.")
    TOTP_USED_CODES.add(code_key)
    return {"status": "verified", "user_id": user_id}


@app.get("/api/v1/reports/private/cache/vulnerable")
def private_report_cache_vulnerable(authorization: str = Header(..., alias="Authorization")):
    user_id = _parse_demo_user_id(authorization)
    response = JSONResponse(content={"user_id": user_id, "report": PRIVATE_REPORTS[user_id]})
    response.headers["Cache-Control"] = "public, max-age=300"
    return response


@app.get("/api/v1/reports/private/cache/secure")
def private_report_cache_secure(authorization: str = Header(..., alias="Authorization")):
    user_id = _parse_demo_user_id(authorization)
    response = JSONResponse(content={"user_id": user_id, "report": PRIVATE_REPORTS[user_id]})
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.get("/api/v1/reports/export/html/vulnerable", response_class=HTMLResponse)
def html_export_vulnerable(display_name: str = "guest"):
    return HTMLResponse(f"<!doctype html><html><body><h1>Report for {display_name}</h1></body></html>")


@app.get("/api/v1/reports/export/html/secure", response_class=HTMLResponse)
def html_export_secure(display_name: str = "guest"):
    safe_name = html.escape(display_name, quote=True)
    return HTMLResponse(f"<!doctype html><html><body><h1>Report for {safe_name}</h1></body></html>")


@app.post("/api/v1/oauth/refresh-rotation/vulnerable")
def oauth_refresh_rotation_vulnerable(payload: RefreshRotationRequest):
    record = REFRESH_ROTATION_DB.get(payload.refresh_token)
    if not record or not record["active"]:
        raise HTTPException(status_code=401, detail="Refresh token geçersiz.")
    return {
        "status": "refreshed",
        "user_id": record["user_id"],
        "refresh_token": payload.refresh_token,
        "warning": "Refresh token rotate edilmedi.",
    }


@app.post("/api/v1/oauth/refresh-rotation/secure")
def oauth_refresh_rotation_secure(payload: RefreshRotationRequest):
    record = REFRESH_ROTATION_DB.get(payload.refresh_token)
    if not record or not record["active"]:
        raise HTTPException(status_code=401, detail="Refresh token geçersiz veya tekrar kullanıldı.")
    record["active"] = False
    replacement = "refresh-rotation-demo-next"
    REFRESH_ROTATION_DB[replacement] = {"user_id": record["user_id"], "active": True}
    return {"status": "refreshed", "user_id": record["user_id"], "refresh_token": replacement}


@app.post("/api/v1/oauth/code/client/vulnerable")
def oauth_code_client_vulnerable(payload: OAuthCodeClientProbe):
    if payload.code not in OAUTH_CODE_CLIENT_BINDINGS:
        raise HTTPException(status_code=400, detail="Authorization code geçersiz.")
    return {
        "status": "exchanged",
        "client_id": payload.client_id,
        "warning": "Code'un bağlı olduğu client doğrulanmadı.",
    }


@app.post("/api/v1/oauth/code/client/secure")
def oauth_code_client_secure(payload: OAuthCodeClientProbe):
    bound_client = OAUTH_CODE_CLIENT_BINDINGS.get(payload.code)
    if not bound_client or not hmac.compare_digest(bound_client, payload.client_id):
        raise HTTPException(status_code=401, detail="Authorization code bu client'a ait değil.")
    return {"status": "exchanged", "client_id": bound_client}


@app.get("/api/v1/reports/download/header/vulnerable")
def download_header_vulnerable(filename: str = "report.txt"):
    disposition = f'attachment; filename="{filename}"'
    return Response(content=b"demo report", media_type="application/octet-stream", headers={"Content-Disposition": disposition})


@app.get("/api/v1/reports/download/header/secure")
def download_header_secure(filename: str = "report.txt"):
    safe_filename = re.sub(r'[\r\n\x00"\\]', "_", filename)
    disposition = f'attachment; filename="{safe_filename}"'
    return Response(content=b"demo report", media_type="application/octet-stream", headers={"Content-Disposition": disposition})


@app.post("/api/v1/sessions/validate/vulnerable")
def session_validate_vulnerable(payload: SessionValidationProbe):
    record = SESSION_TOKEN_DB.get(payload.session_token)
    if not record:
        raise HTTPException(status_code=401, detail="Oturum geçersiz.")
    return {"status": "authenticated", "user_id": record["user_id"], "warning": "Oturum süresi kontrol edilmedi."}


@app.post("/api/v1/sessions/validate/secure")
def session_validate_secure(payload: SessionValidationProbe):
    record = SESSION_TOKEN_DB.get(payload.session_token)
    if not record or record["expires_at"] <= int(time.time()):
        raise HTTPException(status_code=401, detail="Oturum geçersiz veya süresi dolmuş.")
    return {"status": "authenticated", "user_id": record["user_id"]}


@app.get("/api/v1/auth/reset/landing/vulnerable", response_class=HTMLResponse)
def reset_landing_vulnerable(token: str):
    return HTMLResponse(
        "<!doctype html><html><body><h1>Reset password</h1>"
        "<img src=\"https://metrics.attacker.test/pixel\"></body></html>",
        headers={"Referrer-Policy": "unsafe-url"},
    )


@app.get("/api/v1/auth/reset/landing/secure", response_class=HTMLResponse)
def reset_landing_secure(token: str):
    return HTMLResponse(
        "<!doctype html><html><body><h1>Reset password</h1></body></html>",
        headers={"Referrer-Policy": "no-referrer"},
    )


@app.post("/api/v1/oidc/authorized-party/vulnerable")
def oidc_authorized_party_vulnerable(payload: OIDCAuthorizedPartyProbe):
    if OIDC_EXPECTED_CLIENT_ID not in payload.audiences or payload.client_id != OIDC_EXPECTED_CLIENT_ID:
        raise HTTPException(status_code=401, detail="ID token audience geçersiz.")
    return {"status": "authenticated", "subject": payload.subject, "warning": "Çoklu audience için azp doğrulanmadı."}


@app.post("/api/v1/oidc/authorized-party/secure")
def oidc_authorized_party_secure(payload: OIDCAuthorizedPartyProbe):
    if OIDC_EXPECTED_CLIENT_ID not in payload.audiences or payload.client_id != OIDC_EXPECTED_CLIENT_ID:
        raise HTTPException(status_code=401, detail="ID token audience geçersiz.")
    if (len(payload.audiences) > 1 and payload.azp != payload.client_id) or (
        payload.azp is not None and payload.azp != payload.client_id
    ):
        raise HTTPException(status_code=401, detail="ID token azp claim'i istemciyle eşleşmiyor.")
    return {"status": "authenticated", "subject": payload.subject, "azp": payload.client_id}


@app.post("/api/v1/auth/reset/otp/vulnerable")
def reset_otp_vulnerable(payload: ResetOtpAttemptProbe):
    record = RESET_OTP_DB.get(payload.email.lower())
    if not record or payload.code != record["code"]:
        raise HTTPException(status_code=400, detail="Doğrulama kodu geçersiz.")
    return {"status": "verified", "email": payload.email.lower(), "warning": "Deneme sayısı sınırlandırılmadı."}


@app.post("/api/v1/auth/reset/otp/secure")
def reset_otp_secure(payload: ResetOtpAttemptProbe):
    record = RESET_OTP_DB.get(payload.email.lower())
    if not record:
        raise HTTPException(status_code=400, detail="Doğrulama kodu geçersiz.")
    if record["locked"] or record["failed_attempts"] >= 3:
        raise HTTPException(status_code=429, detail="Çok fazla kod denemesi.")
    if payload.code != record["code"]:
        record["failed_attempts"] += 1
        if record["failed_attempts"] >= 3:
            record["locked"] = True
        raise HTTPException(status_code=400, detail="Doğrulama kodu geçersiz.")
    return {"status": "verified", "email": payload.email.lower()}


@app.post("/api/v1/graphql/persisted-query/vulnerable")
def persisted_query_vulnerable(payload: PersistedQueryProbe):
    if payload.query_hash not in PERSISTED_QUERY_ALLOWLIST:
        raise HTTPException(status_code=400, detail="Persisted query bulunamadı.")
    return {"status": "executed", "query": payload.query, "warning": "Query içeriği kayıtlı hash ile karşılaştırılmadı."}


@app.post("/api/v1/graphql/persisted-query/secure")
def persisted_query_secure(payload: PersistedQueryProbe):
    actual_hash = hashlib.sha256(payload.query.encode()).hexdigest()
    if actual_hash != payload.query_hash or payload.query_hash not in PERSISTED_QUERY_ALLOWLIST:
        raise HTTPException(status_code=400, detail="Query kayıtlı içerikle eşleşmiyor.")
    return {"status": "executed", "query": PERSISTED_QUERY_ALLOWLIST[payload.query_hash]}


@app.post("/api/v1/oauth/pkce-method/vulnerable")
def oauth_pkce_method_vulnerable(payload: PkceMethodProbe):
    record = PKCE_CODE_DB.get(payload.code)
    if not record:
        raise HTTPException(status_code=400, detail="Authorization code geçersiz.")
    if record["method"] == "plain":
        calculated = payload.code_verifier
    else:
        calculated = base64.urlsafe_b64encode(
            hashlib.sha256(payload.code_verifier.encode()).digest()
        ).rstrip(b"=").decode()
    if not hmac.compare_digest(calculated, record["challenge"]):
        raise HTTPException(status_code=401, detail="PKCE verifier eşleşmiyor.")
    return {"status": "exchanged", "warning": "plain challenge yöntemi kabul edildi."}


@app.post("/api/v1/oauth/pkce-method/secure")
def oauth_pkce_method_secure(payload: PkceMethodProbe):
    record = PKCE_CODE_DB.get(payload.code)
    if not record or record["method"] != "S256":
        raise HTTPException(status_code=401, detail="Yalnızca S256 PKCE challenge kabul edilir.")
    calculated = base64.urlsafe_b64encode(
        hashlib.sha256(payload.code_verifier.encode()).digest()
    ).rstrip(b"=").decode()
    if not hmac.compare_digest(calculated, record["challenge"]):
        raise HTTPException(status_code=401, detail="PKCE verifier eşleşmiyor.")
    return {"status": "exchanged"}


@app.post("/api/v1/saml/conditions/vulnerable")
def saml_conditions_vulnerable(payload: SamlConditionsProbe):
    if not payload.signature_valid:
        raise HTTPException(status_code=401, detail="SAML imzası geçersiz.")
    return {"status": "authenticated", "subject": payload.subject, "warning": "Assertion zaman koşulları denetlenmedi."}


@app.post("/api/v1/saml/conditions/secure")
def saml_conditions_secure(payload: SamlConditionsProbe):
    now = int(time.time())
    if (
        not payload.signature_valid
        or now < payload.not_before
        or now >= payload.not_on_or_after
    ):
        raise HTTPException(status_code=401, detail="SAML assertion geçersiz veya zaman penceresi dışında.")
    return {"status": "authenticated", "subject": payload.subject}


@app.post("/api/v1/auth/webauthn/origin/vulnerable")
def webauthn_origin_vulnerable(payload: WebAuthnOriginProbe):
    if not payload.signature_valid:
        raise HTTPException(status_code=401, detail="WebAuthn assertion imzası geçersiz.")
    return {"status": "verified", "warning": "Origin ve challenge doğrulanmadı."}


@app.post("/api/v1/auth/webauthn/origin/secure")
def webauthn_origin_secure(payload: WebAuthnOriginProbe):
    if (
        not payload.signature_valid
        or payload.origin != WEBAUTHN_EXPECTED_ORIGIN
        or payload.challenge != WEBAUTHN_EXPECTED_CHALLENGE
    ):
        raise HTTPException(status_code=401, detail="WebAuthn origin veya challenge geçersiz.")
    return {"status": "verified", "origin": WEBAUTHN_EXPECTED_ORIGIN}


@app.post("/api/v1/payments/refund/vulnerable")
def payment_refund_vulnerable(
    payload: RefundProbe,
    authorization: str = Header(..., alias="Authorization"),
):
    user_id = _parse_demo_user_id(authorization)
    record = PAYMENT_REFUND_DB.get(payload.payment_id)
    if not record or record["user_id"] != user_id:
        raise HTTPException(status_code=404, detail="Ödeme bulunamadı.")
    if payload.amount <= 0 or payload.amount > record["captured_amount"]:
        raise HTTPException(status_code=400, detail="İade tutarı geçersiz.")
    return {"status": "refunded", "payment_id": payload.payment_id, "amount": payload.amount, "warning": "Ödeme durumu geçişi doğrulanmadı."}


@app.post("/api/v1/payments/refund/secure")
def payment_refund_secure(
    payload: RefundProbe,
    authorization: str = Header(..., alias="Authorization"),
):
    user_id = _parse_demo_user_id(authorization)
    record = PAYMENT_REFUND_DB.get(payload.payment_id)
    if not record or record["user_id"] != user_id:
        raise HTTPException(status_code=404, detail="Ödeme bulunamadı.")
    if payload.amount <= 0 or payload.amount > record["captured_amount"]:
        raise HTTPException(status_code=400, detail="İade tutarı geçersiz.")
    if record["state"] != "captured":
        raise HTTPException(status_code=409, detail="Ödeme daha önce iade edilmiş veya kapatılmış.")
    record["state"] = "refunded"
    return {"status": "refunded", "payment_id": payload.payment_id, "amount": payload.amount}


@app.post("/api/v1/oauth/refresh-sender/vulnerable")
def oauth_refresh_sender_vulnerable(payload: RefreshSenderProbe):
    record = REFRESH_SENDER_DB.get(payload.refresh_token)
    if not record or not record["active"]:
        raise HTTPException(status_code=401, detail="Refresh token geçersiz.")
    return {"status": "refreshed", "user_id": record["user_id"], "warning": "İstemci anahtarı doğrulanmadı."}


@app.post("/api/v1/oauth/refresh-sender/secure")
def oauth_refresh_sender_secure(payload: RefreshSenderProbe):
    record = REFRESH_SENDER_DB.get(payload.refresh_token)
    if (
        not record
        or not record["active"]
        or not hmac.compare_digest(record["key_thumbprint"], payload.key_thumbprint)
    ):
        raise HTTPException(status_code=401, detail="Refresh token bağlı istemci anahtarıyla eşleşmiyor.")
    return {"status": "refreshed", "user_id": record["user_id"]}


@app.post("/api/v1/uploads/content-type/vulnerable")
def upload_content_type_vulnerable(payload: UploadContentProbe):
    if payload.declared_mime not in UPLOAD_MIME_SIGNATURES:
        raise HTTPException(status_code=415, detail="Dosya türü desteklenmiyor.")
    try:
        base64.b64decode(payload.content_base64, validate=True)
    except (ValueError, binascii.Error):
        raise HTTPException(status_code=400, detail="Dosya içeriği geçersiz.")
    return {"status": "accepted", "filename": payload.filename, "mime_type": payload.declared_mime, "warning": "İçerik imzası kontrol edilmedi."}


@app.post("/api/v1/uploads/content-type/secure")
def upload_content_type_secure(payload: UploadContentProbe):
    spec = UPLOAD_MIME_SIGNATURES.get(payload.declared_mime)
    if not spec or not payload.filename.lower().endswith(spec["extension"]):
        raise HTTPException(status_code=415, detail="Dosya uzantısı ve MIME türü uyuşmuyor.")
    try:
        raw_content = base64.b64decode(payload.content_base64, validate=True)
    except (ValueError, binascii.Error):
        raise HTTPException(status_code=400, detail="Dosya içeriği geçersiz.")
    if not raw_content.startswith(spec["signature"]):
        raise HTTPException(status_code=415, detail="Dosya içeriği bildirilen MIME türüyle uyuşmuyor.")
    return {"status": "accepted", "filename": payload.filename, "mime_type": payload.declared_mime}


@app.post("/api/v1/images/metadata/vulnerable")
def image_metadata_vulnerable(payload: ImageMetadataProbe):
    return {"status": "stored", "asset_id": payload.asset_id, "metadata": payload.metadata, "warning": "Konum ve cihaz metadata'sı temizlenmedi."}


@app.post("/api/v1/images/metadata/secure")
def image_metadata_secure(payload: ImageMetadataProbe):
    sensitive_keys = {"gpslatitude", "gpslongitude", "gps_latitude", "gps_longitude", "cameraserialnumber", "device_serial"}
    safe_metadata = {
        key: value
        for key, value in payload.metadata.items()
        if key.lower() not in sensitive_keys
    }
    return {"status": "stored", "asset_id": payload.asset_id, "metadata": safe_metadata}


@app.post("/api/v1/auth/password-hash/vulnerable")
def password_hash_vulnerable(payload: PasswordEnrollmentProbe):
    password_hash = hashlib.sha256(payload.password.encode()).hexdigest()
    PASSWORD_HASH_DB[payload.username] = password_hash
    return {"status": "stored", "username": payload.username, "password_hash": password_hash, "warning": "Hızlı, saltsız hash kullanıldı."}


@app.post("/api/v1/auth/password-hash/secure")
def password_hash_secure(payload: PasswordEnrollmentProbe):
    salt = secrets.token_bytes(16)
    iterations = 120_000
    digest = hashlib.pbkdf2_hmac("sha256", payload.password.encode(), salt, iterations)
    password_hash = f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"
    PASSWORD_HASH_DB[payload.username] = password_hash
    return {"status": "stored", "username": payload.username, "password_hash": password_hash}


@app.post("/api/v1/support/messages/vulnerable")
def support_message_store_vulnerable(payload: SupportMessageProbe):
    SUPPORT_MESSAGES_DB["vulnerable"] = payload.message
    return {"status": "stored"}


@app.get("/api/v1/support/messages/vulnerable", response_class=HTMLResponse)
def support_message_view_vulnerable():
    message = SUPPORT_MESSAGES_DB["vulnerable"]
    return HTMLResponse(f"<!doctype html><html><body><article>{message}</article></body></html>")


@app.post("/api/v1/support/messages/secure")
def support_message_store_secure(payload: SupportMessageProbe):
    SUPPORT_MESSAGES_DB["secure"] = payload.message
    return {"status": "stored"}


@app.get("/api/v1/support/messages/secure", response_class=HTMLResponse)
def support_message_view_secure():
    message = html.escape(SUPPORT_MESSAGES_DB["secure"], quote=True)
    return HTMLResponse(f"<!doctype html><html><body><article>{message}</article></body></html>")


@app.get("/api/v1/account/transfer-page/vulnerable", response_class=HTMLResponse)
def account_transfer_page_vulnerable():
    return HTMLResponse("<!doctype html><html><body><h1>Confirm transfer</h1><button>Confirm</button></body></html>")


@app.get("/api/v1/account/transfer-page/secure", response_class=HTMLResponse)
def account_transfer_page_secure():
    return HTMLResponse(
        "<!doctype html><html><body><h1>Confirm transfer</h1><button>Confirm</button></body></html>",
        headers={
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "frame-ancestors 'none'",
        },
    )


@app.post("/api/v1/auth/mfa/push/vulnerable")
def mfa_push_vulnerable(payload: MfaPushApprovalProbe):
    challenge = MFA_PUSH_DB.get(payload.challenge_id)
    if not challenge or not payload.approved:
        raise HTTPException(status_code=401, detail="MFA push onayı geçersiz.")
    challenge["approved"] = True
    return {"status": "approved", "warning": "Numara eşleştirmesi denetlenmedi."}


@app.post("/api/v1/auth/mfa/push/secure")
def mfa_push_secure(payload: MfaPushApprovalProbe):
    challenge = MFA_PUSH_DB.get(payload.challenge_id)
    if not challenge or challenge["approved"] or not payload.approved:
        raise HTTPException(status_code=401, detail="MFA push onayı geçersiz veya kullanılmış.")
    if (
        payload.displayed_number != challenge["expected_number"]
        or payload.entered_number != challenge["expected_number"]
    ):
        raise HTTPException(status_code=401, detail="MFA push numarası eşleşmiyor.")
    challenge["approved"] = True
    return {"status": "approved"}


@app.post("/api/v1/auth/webauthn/user-verification/vulnerable")
def webauthn_user_verification_vulnerable(payload: WebAuthnUserVerificationProbe):
    if not payload.signature_valid:
        raise HTTPException(status_code=401, detail="WebAuthn imzası geçersiz.")
    return {"status": "verified", "warning": "userVerified bayrağı zorunlu tutulmadı."}


@app.post("/api/v1/auth/webauthn/user-verification/secure")
def webauthn_user_verification_secure(payload: WebAuthnUserVerificationProbe):
    if not payload.signature_valid or not payload.user_verified:
        raise HTTPException(status_code=401, detail="WebAuthn kullanıcı doğrulaması gerekli.")
    return {"status": "verified", "user_verified": True}


@app.post("/api/v1/graphql/fragments/cycle/vulnerable")
def graphql_fragment_cycle_vulnerable(payload: GraphQLFragmentCycleProbe):
    return {"status": "accepted", "fragments": len(payload.fragments), "warning": "Fragment döngüsü kontrol edilmedi."}


@app.post("/api/v1/graphql/fragments/cycle/secure")
def graphql_fragment_cycle_secure(payload: GraphQLFragmentCycleProbe):
    visiting: set[str] = set()
    visited: set[str] = set()

    def has_cycle(name: str) -> bool:
        if name in visiting:
            return True
        if name in visited:
            return False
        if name not in payload.fragments:
            return True
        visiting.add(name)
        for reference in payload.fragments[name]:
            if has_cycle(reference):
                return True
        visiting.remove(name)
        visited.add(name)
        return False

    if any(has_cycle(name) for name in payload.fragments):
        raise HTTPException(status_code=400, detail="GraphQL fragment döngüsü veya tanımsız referans var.")
    return {"status": "accepted", "fragments": len(payload.fragments)}


@app.get("/api/v1/security/hsts/vulnerable")
def hsts_vulnerable():
    response = JSONResponse(content={"status": "ok"})
    response.headers["Strict-Transport-Security"] = "max-age=0"
    return response


@app.get("/api/v1/security/hsts/secure")
def hsts_secure():
    response = JSONResponse(content={"status": "ok"})
    response.headers["Strict-Transport-Security"] = (
        f"max-age={HSTS_MAX_AGE_SECONDS}; includeSubDomains; preload"
    )
    return response


@app.post("/api/v1/auth/account-status/vulnerable")
def account_status_vulnerable(payload: AccountAuthenticationProbe):
    if payload.user_id not in ACCOUNT_AUTH_DB:
        raise HTTPException(status_code=401, detail="Hesap bulunamadı.")
    return {"status": "authenticated", "user_id": payload.user_id, "warning": "Hesap etkinliği kontrol edilmedi."}


@app.post("/api/v1/auth/account-status/secure")
def account_status_secure(payload: AccountAuthenticationProbe):
    account = ACCOUNT_AUTH_DB.get(payload.user_id)
    if not account or not account["enabled"]:
        raise HTTPException(status_code=401, detail="Hesap devre dışı veya bulunamadı.")
    return {"status": "authenticated", "user_id": payload.user_id}


@app.post("/api/v1/oauth/ropc/vulnerable")
def oauth_ropc_vulnerable(payload: OAuthRopcProbe):
    if OAUTH_ROPC_CREDENTIALS.get(payload.username) != payload.password:
        raise HTTPException(status_code=401, detail="Kullanıcı bilgileri geçersiz.")
    return {"status": "token_issued", "client_id": payload.client_id, "grant_type": "password", "warning": "Legacy ROPC grant etkin."}


@app.post("/api/v1/oauth/ropc/secure")
def oauth_ropc_secure(payload: OAuthRopcProbe):
    raise HTTPException(status_code=400, detail="Resource Owner Password Credentials grant desteklenmiyor.")


@app.post("/api/v1/auth/captcha/vulnerable")
def captcha_login_vulnerable(payload: CaptchaLoginProbe):
    if CAPTCHA_LOGIN_CREDENTIALS.get(payload.username) != payload.password:
        raise HTTPException(status_code=401, detail="Giriş bilgileri geçersiz.")
    return {"status": "authenticated", "username": payload.username, "warning": "CAPTCHA token doğrulanmadı."}


@app.post("/api/v1/auth/captcha/secure")
def captcha_login_secure(payload: CaptchaLoginProbe):
    if CAPTCHA_LOGIN_CREDENTIALS.get(payload.username) != payload.password:
        raise HTTPException(status_code=401, detail="Giriş bilgileri geçersiz.")
    token = CAPTCHA_TOKEN_DB.get(payload.captcha_token)
    if not token or token["used"]:
        raise HTTPException(status_code=401, detail="CAPTCHA token geçersiz veya kullanılmış.")
    token["used"] = True
    return {"status": "authenticated", "username": payload.username}


@app.post("/api/v1/oauth/dpop/ath/vulnerable")
def oauth_dpop_ath_vulnerable(payload: DPoPAccessTokenProbe):
    if not payload.proof_valid:
        raise HTTPException(status_code=401, detail="DPoP proof geçersiz.")
    return {"status": "authorized", "warning": "Proof access token ath claim'iyle bağlanmadı."}


@app.post("/api/v1/oauth/dpop/ath/secure")
def oauth_dpop_ath_secure(payload: DPoPAccessTokenProbe):
    calculated_ath = base64.urlsafe_b64encode(
        hashlib.sha256(payload.access_token.encode()).digest()
    ).rstrip(b"=").decode()
    if (
        not payload.proof_valid
        or payload.access_token != DPoP_ATH_ACCESS_TOKEN
        or not hmac.compare_digest(payload.ath, calculated_ath)
    ):
        raise HTTPException(status_code=401, detail="DPoP ath claim'i access token ile eşleşmiyor.")
    return {"status": "authorized"}


@app.post("/api/v1/oauth/device/approve/vulnerable")
def oauth_device_approve_vulnerable(
    payload: DeviceApprovalProbe,
    authorization: str = Header(..., alias="Authorization"),
):
    user_id = _parse_demo_user_id(authorization)
    record = DEVICE_APPROVAL_DB.get(payload.device_code)
    if not record:
        raise HTTPException(status_code=400, detail="Device code geçersiz.")
    record["approved"] = True
    record["approved_by"] = user_id
    return {"status": "approved", "warning": "Device code sahibi ile oturum kullanıcısı eşleştirilmedi."}


@app.post("/api/v1/oauth/device/approve/secure")
def oauth_device_approve_secure(
    payload: DeviceApprovalProbe,
    authorization: str = Header(..., alias="Authorization"),
):
    user_id = _parse_demo_user_id(authorization)
    record = DEVICE_APPROVAL_DB.get(payload.device_code)
    if not record:
        raise HTTPException(status_code=400, detail="Device code geçersiz.")
    if record["user_id"] != user_id:
        raise HTTPException(status_code=403, detail="Device code farklı kullanıcıya ait.")
    if record["approved"]:
        raise HTTPException(status_code=409, detail="Device code daha önce onaylandı.")
    record["approved"] = True
    record["approved_by"] = user_id
    return {"status": "approved", "user_id": user_id}


@app.post("/api/v1/oauth/dpop/request/vulnerable")
def oauth_dpop_request_vulnerable(payload: DPoPRequestProbe):
    if not payload.proof_valid:
        raise HTTPException(status_code=401, detail="DPoP proof geçersiz.")
    return {"status": "authorized", "warning": "Proof htm ve htu ile bağlanmadı."}


@app.post("/api/v1/oauth/dpop/request/secure")
def oauth_dpop_request_secure(payload: DPoPRequestProbe):
    if (
        not payload.proof_valid
        or payload.htm.upper() != EXPECTED_DPOP_METHOD
        or payload.htu != EXPECTED_DPOP_URL
    ):
        raise HTTPException(status_code=401, detail="DPoP proof isteğin yöntemi veya URL'siyle eşleşmiyor.")
    return {"status": "authorized", "method": EXPECTED_DPOP_METHOD, "url": EXPECTED_DPOP_URL}


@app.post("/api/v1/auth/webauthn/counter/vulnerable")
def webauthn_counter_vulnerable(payload: WebAuthnCounterProbe):
    if payload.credential_id not in WEBAUTHN_COUNTER_DB:
        raise HTTPException(status_code=401, detail="WebAuthn credential bulunamadı.")
    return {"status": "verified", "sign_count": payload.sign_count, "warning": "Signature counter rollback kontrol edilmedi."}


@app.post("/api/v1/auth/webauthn/counter/secure")
def webauthn_counter_secure(payload: WebAuthnCounterProbe):
    previous = WEBAUTHN_COUNTER_DB.get(payload.credential_id)
    if previous is None or payload.sign_count <= previous:
        raise HTTPException(status_code=401, detail="WebAuthn signature counter ilerlemedi.")
    WEBAUTHN_COUNTER_DB[payload.credential_id] = payload.sign_count
    return {"status": "verified", "sign_count": payload.sign_count}


@app.post("/api/v1/saml/nameid/vulnerable")
def saml_nameid_vulnerable(payload: SamlNameIdProbe):
    if not payload.signature_valid:
        raise HTTPException(status_code=401, detail="SAML imzası geçersiz.")
    return {"status": "authenticated", "subject": payload.subject, "warning": "NameID formatı denetlenmedi."}


@app.post("/api/v1/saml/nameid/secure")
def saml_nameid_secure(payload: SamlNameIdProbe):
    if not payload.signature_valid or payload.name_id_format != SAML_EXPECTED_NAMEID_FORMAT:
        raise HTTPException(status_code=401, detail="SAML NameID formatı beklenen türde değil.")
    return {"status": "authenticated", "subject": payload.subject, "name_id_format": payload.name_id_format}


@app.get("/api/v1/proxy/identity/vulnerable")
def proxy_identity_vulnerable(x_authenticated_user: str = Header(..., alias="X-Authenticated-User")):
    user_id = PROXY_IDENTITIES.get(x_authenticated_user)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Proxy kullanıcısı bilinmiyor.")
    return {"status": "authenticated", "user": x_authenticated_user, "user_id": user_id, "warning": "Proxy kimlik imzası doğrulanmadı."}


@app.get("/api/v1/proxy/identity/secure")
def proxy_identity_secure(
    x_authenticated_user: str = Header(..., alias="X-Authenticated-User"),
    x_proxy_signature: str = Header(..., alias="X-Proxy-Signature"),
):
    user_id = PROXY_IDENTITIES.get(x_authenticated_user)
    expected = hmac.new(
        PROXY_IDENTITY_SECRET.encode(), x_authenticated_user.encode(), hashlib.sha256
    ).hexdigest()
    if user_id is None or not hmac.compare_digest(x_proxy_signature, expected):
        raise HTTPException(status_code=401, detail="Güvenilir proxy kimlik imzası geçersiz.")
    return {"status": "authenticated", "user": x_authenticated_user, "user_id": user_id}


@app.post("/api/v1/oauth/response-issuer/vulnerable")
def oauth_response_issuer_vulnerable(payload: OAuthIssuerProbe):
    if payload.code not in OAUTH_RESPONSE_ISSUERS:
        raise HTTPException(status_code=400, detail="Authorization response code geçersiz.")
    return {"status": "accepted", "warning": "Authorization response iss değeri kontrol edilmedi."}


@app.post("/api/v1/oauth/response-issuer/secure")
def oauth_response_issuer_secure(payload: OAuthIssuerProbe):
    expected_issuer = OAUTH_RESPONSE_ISSUERS.get(payload.code)
    if not expected_issuer or not hmac.compare_digest(expected_issuer, payload.iss):
        raise HTTPException(status_code=401, detail="Authorization response issuer eşleşmiyor.")
    return {"status": "accepted", "iss": expected_issuer}


@app.post("/api/v1/orders/monetary-rounding/vulnerable")
def monetary_rounding_vulnerable(payload: MonetaryCalculationProbe):
    if payload.unit_price < 0 or payload.quantity < 1:
        raise HTTPException(status_code=400, detail="Sipariş tutarı geçersiz.")
    total = payload.unit_price * payload.quantity
    return {"status": "calculated", "total": total, "warning": "Binary float sonucu para hassasiyetine yuvarlanmadı."}


@app.post("/api/v1/orders/monetary-rounding/secure")
def monetary_rounding_secure(payload: MonetaryCalculationProbe):
    if payload.unit_price < 0 or payload.quantity < 1:
        raise HTTPException(status_code=400, detail="Sipariş tutarı geçersiz.")
    total = (Decimal(str(payload.unit_price)) * payload.quantity).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_UP
    )
    return {"status": "calculated", "total": str(total)}


@app.get("/api/v1/graphql/get/vulnerable")
def graphql_get_vulnerable(query: str):
    is_mutation = query.lstrip().lower().startswith("mutation")
    return {"status": "executed", "mutation_executed": is_mutation, "warning": "State-changing GraphQL operation GET üzerinden çalıştırıldı."}


@app.get("/api/v1/graphql/get/secure")
def graphql_get_secure(query: str):
    if query.lstrip().lower().startswith("mutation"):
        raise HTTPException(status_code=405, detail="GraphQL mutation GET ile çalıştırılamaz.")
    return {"status": "executed", "mutation_executed": False}


@app.get("/api/v1/security/csp-nonce/vulnerable", response_class=HTMLResponse)
def csp_nonce_vulnerable():
    nonce = "static-csp-nonce-demo"
    body = f'<html><body><script nonce="{nonce}">window.labReady=true;</script></body></html>'
    return HTMLResponse(body, headers={"Content-Security-Policy": f"default-src 'self'; script-src 'nonce-{nonce}'"})


@app.get("/api/v1/security/csp-nonce/secure", response_class=HTMLResponse)
def csp_nonce_secure():
    nonce = secrets.token_urlsafe(18)
    body = f'<html><body><script nonce="{nonce}">window.labReady=true;</script></body></html>'
    return HTMLResponse(body, headers={"Content-Security-Policy": f"default-src 'self'; script-src 'nonce-{nonce}'"})


@app.post("/api/v1/authorization/policy/vulnerable")
def authorization_policy_vulnerable(payload: PolicyDecisionProbe):
    if not payload.policy_service_available:
        return {"status": "authorized", "warning": "Policy service unavailable olduğunda fail-open uygulandı."}
    if not payload.allowed:
        raise HTTPException(status_code=403, detail="Policy isteği reddetti.")
    return {"status": "authorized"}


@app.post("/api/v1/authorization/policy/secure")
def authorization_policy_secure(payload: PolicyDecisionProbe):
    if not payload.policy_service_available:
        raise HTTPException(status_code=503, detail="Authorization policy servisi kullanılamıyor.")
    if not payload.allowed:
        raise HTTPException(status_code=403, detail="Policy isteği reddetti.")
    return {"status": "authorized"}
