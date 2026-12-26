"""Raqib — منصة عربية لفحص أمان المواقع.

الفحص السلبي: بيشتغل فورًا على أي نطاق (قراءة بيانات عامة).
الفحص النشط (Nuclei): بيشتغل بس بعد إثبات ملكية النطاق (ملف تحقق أو DNS TXT).
"""
import asyncio, hashlib, hmac, json, os, secrets, time, uuid
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from scanner import passive, active, feeds
from scanner.models import site_risk_score, sort_findings
from scanner.report import build_report

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
DATA.mkdir(exist_ok=True)
SECRET = os.environ.get("RAQIB_SECRET") or hashlib.sha256(str(BASE).encode()).hexdigest()

app = FastAPI(title="Raqib — فحص أمان المواقع", version="1.0")
SCANS = {}
RATE = {}
MAX_PER_10MIN = 6


class ScanReq(BaseModel):
    url: str
    active: bool = False


def verify_token(host: str) -> str:
    return hmac.new(SECRET.encode(), host.encode(), hashlib.sha256).hexdigest()[:32]


def clean_target(url: str):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()
    if not host or "." not in host:
        raise HTTPException(400, "اكتب نطاق صحيح، مثال: example.com")
    blocked = ("localhost", "127.", "0.0.0.0", "169.254.", "::1")
    if os.environ.get("RAQIB_ALLOW_LOCAL") == "1":
        return f"{p.scheme}://{p.netloc}", host, p.netloc
    if host.startswith(blocked) or host.endswith(".local"):
        raise HTTPException(400, "الفحص على العناوين المحلية غير مسموح")
    return f"{p.scheme}://{p.netloc}", host, p.netloc


def rate_ok(ip: str):
    now = time.time()
    hits = [t for t in RATE.get(ip, []) if now - t < 600]
    if len(hits) >= MAX_PER_10MIN:
        raise HTTPException(429, "عدد الفحوصات كتير من نفس الجهاز. استنى شوية وجرّب تاني.")
    hits.append(now)
    RATE[ip] = hits


async def verify_ownership(host: str, netloc: str = None):
    """بيتحقق من ملكية النطاق: ملف على الموقع أو سجل DNS TXT."""
    token = verify_token(host)
    netloc = netloc or host
    urls = [f"https://{netloc}/.well-known/raqib-verify.txt", f"http://{netloc}/.well-known/raqib-verify.txt"]
    async with httpx.AsyncClient(timeout=10, follow_redirects=True,
                                 headers={"User-Agent": passive.UA}) as c:
        for u in urls:
            try:
                r = await c.get(u)
                if r.status_code == 200 and token in r.text:
                    return True, f"التحقق نجح من {u}"
            except Exception:
                pass
        try:
            r = await c.get("https://cloudflare-dns.com/dns-query",
                            params={"name": f"_raqib.{host}", "type": "TXT"},
                            headers={"accept": "application/dns-json"}, timeout=10)
            for a in r.json().get("Answer", []):
                if token in a.get("data", ""):
                    return True, f"التحقق نجح من سجل DNS TXT على _raqib.{host}"
        except Exception:
            pass
    return False, "مافيش إثبات ملكية"


async def run_scan(scan_id, url, host, use_active):
    scan = SCANS[scan_id]
    scan["status"] = "running"

    async def progress(step):
        scan["progress"] = step

    try:
        res = await passive.run_passive(host, url, progress=progress)
        if not res.get("ok"):
            scan["status"] = "error"
            scan["error"] = res.get("error", "فشل الفحص")
            return
        findings = res["findings"]
        scan["meta"] = res.get("meta", {})
        if use_active:
            act, err = await active.run_nuclei(url, progress=progress)
            findings.extend(act)
            if err:
                scan["warnings"].append(err)
        scan["progress"] = "مطابقة الثغرات مع NVD وEPSS وKEV"
        try:
            await feeds.enrich(findings)
        except Exception as e:
            scan["warnings"].append("تعذّر جلب بيانات NVD/EPSS: " + str(e)[:120])
        scan["findings"] = [f.to_dict() for f in sort_findings(findings)]
        scan["score"] = site_risk_score(findings)
        scan["status"] = "done"
        scan["progress"] = "تم"
        scan["finished"] = time.time()
        (DATA / f"{scan_id}.json").write_text(json.dumps(scan, ensure_ascii=False, indent=1), encoding="utf-8")
    except Exception as e:
        scan["status"] = "error"
        scan["error"] = f"خطأ غير متوقع: {e}"


@app.get("/api/health")
async def health():
    return {"ok": True, "service": "raqib", "version": "1.0"}


@app.get("/api/verify/{host:path}")
async def verify_info(host: str):
    host = host.strip().lower()
    token = verify_token(host)
    ok, msg = await verify_ownership(host)
    return {
        "host": host, "token": token, "verified": ok, "message": msg,
        "methods": {
            "file": {"path": "/.well-known/raqib-verify.txt", "content": token,
                     "url": f"https://{host}/.well-known/raqib-verify.txt"},
            "dns": {"record": f"_raqib.{host}", "type": "TXT", "content": token},
        },
    }


@app.post("/api/scan")
async def start_scan(req: ScanReq, request: Request):
    ip = request.client.host if request.client else "?"
    rate_ok(ip)
    url, host, netloc = clean_target(req.url)
    if req.active:
        ok, msg = await verify_ownership(host, netloc)
        if not ok:
            raise HTTPException(403, "الفحص النشط محتاج إثبات ملكية النطاق أولًا. " + msg)
    scan_id = uuid.uuid4().hex[:12]
    SCANS[scan_id] = {
        "id": scan_id, "url": url, "host": host, "created": time.time(),
        "status": "queued", "progress": "في الانتظار", "findings": [], "score": {},
        "meta": {}, "warnings": [], "mode": "active" if req.active else "passive",
        "mode_ar": "نشط (Nuclei)" if req.active else "سلبي",
    }
    asyncio.create_task(run_scan(scan_id, url, host, req.active))
    return {"id": scan_id, "status": "queued"}


@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str):
    s = SCANS.get(scan_id)
    if not s:
        p = DATA / f"{scan_id}.json"
        if p.exists():
            return json.loads(p.read_text(encoding="utf-8"))
        raise HTTPException(404, "الفحص مش موجود")
    return s


@app.get("/api/scan/{scan_id}/report", response_class=HTMLResponse)
async def report(scan_id: str, download: int = 0):
    s = SCANS.get(scan_id)
    if not s:
        p = DATA / f"{scan_id}.json"
        if p.exists():
            s = json.loads(p.read_text(encoding="utf-8"))
        else:
            raise HTTPException(404, "الفحص مش موجود")
    html = build_report(s)
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="raqib-{scan_id}.html"'
    return HTMLResponse(html, headers=headers)


@app.get("/", response_class=HTMLResponse)
async def index():
    return (BASE / "static" / "index.html").read_text(encoding="utf-8")


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots():
    return "User-agent: *\nDisallow: /api/\n"


app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")
