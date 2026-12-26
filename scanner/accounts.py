"""حسابات المستخدمين — طبقة مبسطة للمرحلة الأولى.

التخزين: مستودع GitHub خاص (raqib-data/users.json) — بلا قاعدة بيانات.
كلمات السر: scrypt + ملح عشوائي (stdlib، بدون مكتبات خارجية).
الجلسات: توكن موقّع HMAC-SHA256 (uid + وقت انتهاء) بسرّ المنصة.
"""
import base64, hashlib, hmac, json, os, secrets, time

import httpx

from .store import GH_REPO, GH_TOKEN, _h, API

PATH = "users.json"


def _load_users(users):
    return users


async def _read():
    url = f"{API}/repos/{GH_REPO}/contents/{PATH}"
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.get(url, headers=_h())
        if r.status_code != 200:
            return {}, None
        j = r.json()
        return json.loads(base64.b64decode(j["content"]).decode()), j["sha"]


async def _write(users, sha, msg):
    url = f"{API}/repos/{GH_REPO}/contents/{PATH}"
    body = {"message": msg,
            "content": base64.b64encode(json.dumps(users, ensure_ascii=False, indent=1).encode()).decode()}
    if sha:
        body["sha"] = sha
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.put(url, headers=_h(), json=body)
        return r.status_code in (200, 201)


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
    users, sha = await _read()
    if email in users:
        return None, "الإيميل مسجّل بالفعل"
    salt, h = hash_password(password)
    uid = "u_" + secrets.token_hex(8)
    users[email] = {"id": uid, "salt": salt, "hash": h, "created": int(time.time()), "role": "owner"}
    ok = await _write(users, sha, f"signup {email}")
    return ({"id": uid, "email": email} if ok else None), (None if ok else "تعذّر إنشاء الحساب")


async def login(email: str, password: str):
    users, _ = await _read()
    u = users.get(email.strip().lower())
    if not u or not check_password(password, u["salt"], u["hash"]):
        return None
    return {"id": u["id"], "email": email.strip().lower()}
