"""تخزين سجل الفحوصات — مستودع GitHub خاص (مجاني، بلا قاعدة بيانات).

كل فحص بيتحفظ كـ JSON في: data/<host>/<timestamp>.json
وبنقرأ آخر N فحص لعرض الاتجاه وكشف الرجوع (Regression).
"""
import base64, json, os, time
from urllib.parse import quote

import httpx

GH_TOKEN = os.environ.get("RAQIB_GH_TOKEN", "")
GH_REPO = os.environ.get("RAQIB_GH_REPO", "minasar326-rgb/raqib-data")
API = "https://api.github.com"


def enabled():
    return bool(GH_TOKEN and GH_REPO)


def _h():
    return {"Authorization": f"Bearer {GH_TOKEN}", "Accept": "application/vnd.github+json"}


async def _put(path, content, message):
    url = f"{API}/repos/{GH_REPO}/contents/{quote(path)}"
    body = {"message": message,
            "content": base64.b64encode(json.dumps(content, ensure_ascii=False).encode()).decode()}
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.put(url, headers=_h(), json=body)
        return r.status_code in (200, 201)


async def _list(host):
    url = f"{API}/repos/{GH_REPO}/contents/{quote('data/' + host)}"
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.get(url, headers=_h())
        if r.status_code != 200:
            return []
        return sorted([f["name"] for f in r.json() if f["name"].endswith(".json")])


async def _get(path):
    url = f"{API}/repos/{GH_REPO}/contents/{quote(path)}"
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.get(url, headers=_h())
        if r.status_code != 200:
            return None
        raw = base64.b64decode(r.json()["content"]).decode()
        return json.loads(raw)


async def save(scan):
    if not enabled():
        return False
    host = scan.get("host", "unknown")
    slim = {k: scan.get(k) for k in ("id", "url", "host", "created", "score", "mode", "verified", "duration")}
    slim["findings"] = [{"id": f["id"], "title": f["title"], "severity": f["severity"],
                         "confidence": f.get("confidence"), "risk": (f.get("risk") or {}).get("score"),
                         "status": f.get("status", "new")} for f in scan.get("findings", [])]
    return await _put(f"data/{host}/{int(scan.get('created', time.time()))}.json", slim, f"scan {host}")


async def history(host, limit=8):
    if not enabled():
        return []
    files = await _list(host)
    out = []
    for name in files[-limit:][::-1]:
        d = await _get(f"data/{host}/{name}")
        if d:
            out.append(d)
    return out


def compare(prev, cur):
    """مقارنة فحصين: جديد / اتصلح / رجع تاني."""
    if not prev:
        return {"new": len(cur.get("findings", [])), "fixed": 0, "reopened": 0}
    p_ids = {f["id"] for f in prev.get("findings", [])}
    c_ids = {f["id"] for f in cur.get("findings", [])}
    return {
        "new": len(c_ids - p_ids),
        "fixed": len(p_ids - c_ids),
        "reopened": len(c_ids & p_ids),
        "risk_prev": (prev.get("score") or {}).get("risk"),
        "risk_now": (cur.get("score") or {}).get("risk"),
    }
