"""التحقق من الملكية بحساب GitHub (OAuth) — من غير ملف ولا كود.

الفكرة: المستخدم بيدخل بحساب GitHub بتاعه، والمنصة بتقرأ قائمة مستودعاته
اللي فيها GitHub Pages، ولو المستودع هو اللي بينشر الموقع اللي بيتم فحصه،
يبقى الملكية متأكدة. مفيش ملف بنحطّه ومفيش كود بيتغير.

مفيش توكن GitHub بيتخزّن: التوكن بيتستخدم في لحظة الـcallback بس،
والنتيجة بتتحفظ كسجل تحقق (مين، أنهي مستودع، إمتى).
"""
import base64, hashlib, hmac, json, os, time
from urllib.parse import urlencode

import httpx

from . import docs

PATH = "oauth.json"
VERIFY_PATH = "verifications.json"
AUTHORIZE = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"
SCOPE = "read:user"


async def config():
    cid = os.environ.get("RAQIB_GH_CLIENT_ID", "")
    sec = os.environ.get("RAQIB_GH_CLIENT_SECRET", "")
    if cid and sec:
        return {"client_id": cid, "client_secret": sec, "source": "env"}
    d = await docs.load(PATH, {})
    return {"client_id": d.get("client_id", ""), "client_secret": d.get("client_secret", ""),
            "source": "repo" if d.get("client_id") else ""}


async def save_config(cid, sec):
    def apply(d):
        d["client_id"] = cid
        d["client_secret"] = sec
        d["saved"] = int(time.time())
        return d
    await docs.mutate(PATH, apply, "oauth config")
    return await config()


def sign(payload: dict, secret: str) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
    sig = hmac.new(secret.encode(), raw.encode(), hashlib.sha256).hexdigest()[:32]
    return raw + "." + sig


def unsign(token: str, secret: str):
    try:
        raw, sig = token.rsplit(".", 1)
        good = hmac.new(secret.encode(), raw.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, good):
            return None
        data = json.loads(base64.urlsafe_b64decode(raw.encode()).decode())
        if int(data.get("ts", 0)) < time.time() - 3600:
            return None
        return data
    except Exception:
        return None


def authorize_url(client_id: str, state: str, redirect_uri: str):
    return AUTHORIZE + "?" + urlencode({"client_id": client_id, "scope": SCOPE,
                                        "state": state, "redirect_uri": redirect_uri,
                                        "allow_signup": "false"})


DEVICE_CODE_URL = "https://github.com/login/device/code"


async def device_start(client_id, scope="read:user"):
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(DEVICE_CODE_URL, data={"client_id": client_id, "scope": scope},
                         headers={"Accept": "application/json"})
        if r.status_code != 200:
            return None, f"GitHub رفض الطلب ({r.status_code})"
        return r.json(), None


async def device_poll(client_id, device_code):
    """يرجّع (token, error). error = authorization_pending لحد ما المستخدم يوافق."""
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(TOKEN_URL, data={"client_id": client_id, "device_code": device_code,
                                          "grant_type": "urn:ietf:params:oauth:grant-type:device_code"},
                         headers={"Accept": "application/json"})
        j = r.json()
        if j.get("access_token"):
            return j["access_token"], None
        return None, j.get("error", "unknown")


async def user_repos(token):
    async with httpx.AsyncClient(timeout=25) as c:
        h = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
        u = await c.get("https://api.github.com/user", headers=h)
        if u.status_code != 200:
            return None, "تعذّر قراءة حساب GitHub"
        login = u.json().get("login", "")
        repos, page = [], 1
        while page <= 3:
            rr = await c.get("https://api.github.com/user/repos",
                             params={"per_page": 100, "page": page, "affiliation": "owner",
                                     "sort": "updated"}, headers=h)
            if rr.status_code != 200:
                break
            batch = rr.json()
            if not batch:
                break
            for repo in batch:
                if not repo.get("has_pages"):
                    continue
                name = repo.get("name", "")
                root = f"{login}.github.io"
                url = (f"https://{root}/" if name.lower() == root.lower()
                       else f"https://{root}/{name}/")
                repos.append({"repo": repo.get("full_name"), "name": name, "url": url})
            page += 1
        return {"login": login, "repos": repos}, None


async def exchange(client_id, client_secret, code, redirect_uri):
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(TOKEN_URL, data={"client_id": client_id, "client_secret": client_secret,
                                          "code": code, "redirect_uri": redirect_uri},
                         headers={"Accept": "application/json"})
        if r.status_code != 200:
            return None, f"GitHub رفض الطلب ({r.status_code})"
        tok = r.json().get("access_token")
        if not tok:
            return None, r.json().get("error_description", "مفيش توكن")
        h = {"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"}
        u = await c.get("https://api.github.com/user", headers=h)
        if u.status_code != 200:
            return None, "تعذّر قراءة حساب GitHub"
        login = u.json().get("login", "")
        repos = []
        page = 1
        while page <= 3:
            rr = await c.get("https://api.github.com/user/repos",
                             params={"per_page": 100, "page": page, "affiliation": "owner",
                                     "sort": "updated"}, headers=h)
            if rr.status_code != 200:
                break
            batch = rr.json()
            if not batch:
                break
            for repo in batch:
                if not repo.get("has_pages"):
                    continue
                name = repo.get("name", "")
                root = f"{login}.github.io"
                url = (f"https://{root}/" if name.lower() == root.lower()
                       else f"https://{root}/{name}/")
                repos.append({"repo": repo.get("full_name"), "name": name, "url": url,
                              "private": repo.get("private", False)})
            page += 1
        return {"login": login, "repos": repos}, None


async def verified_host(host):
    d = await docs.load(VERIFY_PATH, {"hosts": {}})
    hosts = d.get("hosts") or {}
    h = (host or "").strip().lower().rstrip(".")
    if h.startswith("www."):
        h = h[4:]
    for key in (h, "www." + h, h.split(":")[0]):
        if key in hosts:
            return hosts[key]
    return None


async def save_verification(host, repo, login, by=""):
    def apply(d):
        key = (host or "").strip().lower().rstrip(".")
        if key.startswith("www."):
            key = key[4:]
        d.setdefault("hosts", {})[key] = {
            "provider": "github", "repo": repo, "login": login,
            "at": int(time.time()), "by": by,
        }
        return d
    await docs.mutate(VERIFY_PATH, apply, f"verify {host}")
    return await verified_host(host)
