"""تخزين مستندات JSON على مستودع البيانات الخاص (مجاني) أو ملفات محلية كبديل.

كل مستند بيتحفظ في مسار ثابت (orgs.json / watchlist.json / exceptions.json ...).
الكتابة بتستخدم sha للملف (GitHub Contents API) مع إعادة محاولة عشان
التحديثات المتزامنة متضيّعش بيانات.
"""
import base64, json, os, tempfile
from urllib.parse import quote

import httpx

from .store import GH_REPO, GH_TOKEN, API, _h

LOCAL = os.environ.get("RAQIB_DATA", "/tmp")


def enabled():
    return bool(GH_TOKEN and GH_REPO)


def _local_path(path):
    return os.path.join(LOCAL, "docs-" + path.replace("/", "_"))


async def _read(path):
    if not enabled():
        try:
            with open(_local_path(path), encoding="utf-8") as fh:
                return json.load(fh), None
        except Exception:
            return {}, None
    url = f"{API}/repos/{GH_REPO}/contents/{quote(path)}"
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.get(url, headers=_h())
        if r.status_code != 200:
            return {}, None
        j = r.json()
        return json.loads(base64.b64decode(j["content"]).decode()), j["sha"]


async def _write(path, doc, sha, message):
    raw = json.dumps(doc, ensure_ascii=False, indent=1)
    if not enabled():
        try:
            with open(_local_path(path), "w", encoding="utf-8") as fh:
                fh.write(raw)
            return True
        except Exception:
            return False
    url = f"{API}/repos/{GH_REPO}/contents/{quote(path)}"
    body = {"message": message, "content": base64.b64encode(raw.encode()).decode()}
    if sha:
        body["sha"] = sha
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.put(url, headers=_h(), json=body)
        return r.status_code in (200, 201)


async def load(path, default=None):
    doc, _ = await _read(path)
    if not doc:
        return default if default is not None else {}
    return doc


async def save(path, doc, message="update"):
    for _ in range(4):
        _, sha = await _read(path)
        if await _write(path, doc, sha, message):
            return True
    return False


async def mutate(path, fn, message="update"):
    """قراءة + تعديل + كتابة مع إعادة محاولة عند التعارض."""
    for _ in range(4):
        doc, sha = await _read(path)
        doc = doc or {}
        new = fn(doc)
        if new is None:
            new = doc
        if await _write(path, new, sha, message):
            return new
    return None
