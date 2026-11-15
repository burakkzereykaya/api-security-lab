from fastapi import FastAPI, HTTPException, Header,Request,Body,File, UploadFile,Body
from pydantic import BaseModel
from typing import Optional
import time
import urllib.request
from urllib.parse import urlparse
import jwt
import os
import subprocess
import ipaddress
from fastapi.responses import RedirectResponse,PlainTextResponse,JSONResponse
import pickle
import base64
import re
from jinja2 import Template
import asyncio
import jwt
import random
import secrets
import xml.etree.ElementTree as ET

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

class ImportDataModel(BaseModel):
    payload_base64: str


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


UPLOAD_DIR = "/tmp/uploads"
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