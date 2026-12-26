"""حسابات المستخدمين — طبقة مبسطة للمرحلة الأولى.

التخزين: مستودع GitHub خاص (raqib-data/users.json) — بلا قاعدة بيانات.
كلمات السر: scrypt + ملح عشوائي (stdlib، بدون مكتبات خارجية).
الجلسات: توكن موقّع HMAC-SHA256 (uid + وقت انتهاء) بسرّ المنصة.
"""
import base64, hashlib, hmac, json, os, secrets, time

from . import docs
from .store import GH_REPO, GH_TOKEN, API

PATH = "users.json"


def _load_users(users):
    return users


async def _read():
    """users.json من مستودع البيانات (أو ملف محلي في التطوير)."""
    return await docs.load(PATH, {}), None


def hash_password(pw: str, salt: str = None):
    salt = salt or secrets.token_hex(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt.encode(), n=2 ** 14, r=8, p=1, dklen=32)
    return salt, base64.b64encode(dk).decode()


def check_password(pw: str, salt: str, hashed: str):
    dk = hashlib.scrypt(pw.encode(), salt=salt.encode(), n=2 ** 14, r=8, p=1, dklen=32)
    return hmac.compare_digest(base64.b64encode(dk).decode(), hashed)


def make_token(uid: str, secret: str, days: int = 14):
    exp = int(time.time()) + days * 86400
    payload = f"{uid}.{exp}"
    sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()[:32]
    return base64.urlsafe_b64encode(f"{payload}.{sig}".encode()).decode()


def verify_token(token: str, secret: str):
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        uid, exp, sig = raw.rsplit(".", 2)
        if int(exp) < time.time():
            return None
        good = hmac.new(secret.encode(), f"{uid}.{exp}".encode(), hashlib.sha256).hexdigest()[:32]
        return uid if hmac.compare_digest(sig, good) else None
    except Exception:
        return None


async def signup(email: str, password: str):
    email = email.strip().lower()
    if "@" not in email or len(password) < 8:
        return None, "الإيميل لازم يكون صحيح والباسورد ٨ حروف على الأقل"
    made = {}

    def apply(users):
        if email in users:
            return users
        salt, h = hash_password(password)
        uid = "u_" + secrets.token_hex(8)
        users[email] = {"id": uid, "salt": salt, "hash": h,
                        "created": int(time.time()), "role": "owner"}
        made.update({"id": uid, "email": email})
        return users

    doc = await docs.mutate(PATH, apply, f"signup {email}")
    if not doc:
        return None, "تعذّر إنشاء الحساب، جرّب تاني"
    if made.get("id") and doc.get(email, {}).get("id") == made["id"]:
        return {"id": made["id"], "email": email}, None
    return None, "الإيميل مسجّل بالفعل"


async def login(email: str, password: str):
    users, _ = await _read()
    u = users.get(email.strip().lower())
    if not u or not check_password(password, u["salt"], u["hash"]):
        return None
    return {"id": u["id"], "email": email.strip().lower()}


async def by_id(uid):
    users, _ = await _read()
    for email, u in users.items():
        if u.get("id") == uid:
            return {"id": uid, "email": email, "created": u.get("created")}
    return None


async def by_email(email):
    users, _ = await _read()
    u = users.get((email or "").strip().lower())
    if not u:
        return None
    return {"id": u["id"], "email": email.strip().lower()}
