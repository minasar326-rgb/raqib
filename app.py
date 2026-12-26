"""Raqib — منصة عربية لإدارة سطح الهجوم والمخاطر الأمنية.

Architecture (Modular Monolith):
  Control Plane   → الأصول، التحقق من الملكية، الفحوصات، التقارير
  Scanning Plane  → الفحص السلبي (+ محركات نشطة في النسخة ذاتية الاستضافة)
  Intelligence    → NVD / EPSS / CISA KEV + محرك المخاطر + طبقة الـAI
"""
import asyncio, hashlib, hmac, json, os, time, uuid
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from scanner import passive, active, feeds, ai, store, accounts, risk as riskeng
from scanner.evidence import make_evidence, confidence_for, RULE_VERSION, ENGINE_VERSION
from scanner.models import sort_findings
from scanner.report import build_report
from scanner.pdf import build_pdf

BASE = Path(__file__).resolve().parent
_default_data = "/tmp/raqib-data" if os.environ.get("VERCEL") else str(BASE / "data")
DATA = Path(os.environ.get("RAQIB_DATA", _default_data))
try:
    DATA.mkdir(parents=True, exist_ok=True)
except Exception:
    DATA = Path("/tmp")
    DATA.mkdir(parents=True, exist_ok=True)
SECRET = os.environ.get("RAQIB_SECRET") or hashlib.sha256(str(BASE).encode()).hexdigest()
SELF_HOSTED = os.environ.get("RAQIB_SELF_HOSTED", "0") == "1"
MAX_AI_FINDINGS = int(os.environ.get("RAQIB_MAX_AI", "8"))

app = FastAPI(title="Raqib — منصة إدارة سطح الهجوم", version="2.0")
SCANS = {}
RATE = {}
MAX_PER_10MIN = int(os.environ.get("RAQIB_RATE", "10"))


class AuthReq(BaseModel):
    email: str
    password: str


class ScanReq(BaseModel):
    url: str
    active: bool = False
    criticality: str = "high"
    exposure: str = "public"
    webhook: str = ""          # اختياري: إشعار فوري بعد الفحص (Integrations)


def verify_token(host: str) -> str:
    return hmac.new(SECRET.encode(), host.encode(), hashlib.sha256).hexdigest()[:32]


def clean_target(url: str):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()
    if not host or "." not in host:
        raise HTTPException(400, "اكتب نطاق صحيح، مثال: example.com")
    if os.environ.get("RAQIB_ALLOW_LOCAL") == "1":
        return f"{p.scheme}://{p.netloc}", host, p.netloc
    if host.startswith(("localhost", "127.", "0.0.0.0", "169.254.", "::1")) or host.endswith(".local"):
        raise HTTPException(400, "الفحص على العناوين المحلية غير مسموح")
    return f"{p.scheme}://{p.netloc}", host, p.netloc


def rate_ok(ip: str):
    now = time.time()
    hits = [t for t in RATE.get(ip, []) if now - t < 600]
    if len(hits) >= MAX_PER_10MIN:
        raise HTTPException(429, "عدد الفحوصات كتير من نفس الجهاز. استنى شوية وجرب تاني.")
    hits.append(now)
    RATE[ip] = hits


async def verify_ownership(host: str, netloc: str = None):
    token = verify_token(host)
    netloc = netloc or host
    urls = [f"https://{netloc}/.well-known/raqib-verify.txt",
            f"http://{netloc}/.well-known/raqib-verify.txt"]
    async with httpx.AsyncClient(timeout=10, follow_redirects=True, headers={"User-Agent": passive.UA}) as c:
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


async def verify_headers(resp_ok_headers, findings):
    """إعادة تحقق سريعة لهيدرز الأمان: نقرة واحدة على نفس الصفحة."""
    confirmed = 0
    for f in findings:
        if f.category != "headers":
            continue
        key = f.id.replace("header-", "")
        if key in resp_ok_headers:
            f.verification = {"rechecked": True, "still_missing": False}
        else:
            f.verification = {"rechecked": True, "still_missing": True}
            confirmed += 1
    return confirmed


async def execute_scan(url, host, netloc, use_active, criticality="high", exposure="public", progress=None):
    async def p(step):
        if progress:
            await progress(step)

    t0 = time.time()
    # فحوصات المسارات المكشوفة وFirebase بتحتاج إثبات ملكية (مش فحص سلبي بحت)
    verified = False
    if use_active:
        verified = True
    else:
        try:
            verified, _msg = await verify_ownership(host, netloc)
        except Exception:
            verified = False
    res = await passive.run_passive(host, url, progress=p, allow_probing=verified)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "فشل الفحص")}
    findings = res["findings"]
    meta = res.get("meta", {})
    warnings = []
    if not verified:
        warnings.append("فحوصات الملفات المكشوفة وFirebase اتعطّلت لأن ملكية النطاق مش متأكدة. "
                        "أضف ملف التحقق أو سجل DNS وشغّل الفحص تاني عشان تشغيلها.")

    # إعادة تحقق لهيدرز الأمان (Verification pass)
    await p("إعادة تحقق مستقلة")
    try:
        async with httpx.AsyncClient(timeout=12, headers={"User-Agent": passive.UA}) as c:
            r = await c.get(meta.get("final_url") or url, follow_redirects=True)
            present = {k.lower() for k in r.headers}
        await verify_headers(present, findings)
    except Exception:
        pass

    if use_active:
        await p("الفحص النشط (Nuclei)")
        act, err = await active.run_nuclei(url, progress=p)
        findings.extend(act)
        if err:
            warnings.append(err)

    await p("مطابقة NVD وEPSS وKEV")
    try:
        await feeds.enrich(findings)
    except Exception as e:
        warnings.append("تعذّر جلب بيانات NVD/EPSS: " + str(e)[:120])

    # Evidence + Confidence لكل نتيجة
    await p("تسجيل الأدلة ومستوى الثقة")
    for f in findings:
        rechecked = bool(f.verification.get("still_missing") or f.verification.get("rechecked"))
        deterministic = f.category in ("headers", "tls", "cookies", "dns", "exposure")
        f.confidence = confidence_for(deterministic, rechecked or f.category in ("exposure", "secrets", "firebase"))
        f.evidence_record = make_evidence(
            test_id=f.id,
            request_desc=f"GET {(meta.get('final_url') or url)} [{f.category}]",
            response_excerpt=f.evidence,
            status_code=meta.get("status"),
            headers={"server": meta.get("server", ""), "content-type": meta.get("content_type", "")},
        )

    # محرك المخاطر (أبعاد منفصلة)
    await p("حساب المخاطر")
    for f in findings:
        f.risk = riskeng.finding_risk(f, asset_criticality=criticality, exposure=exposure, confidence=f.confidence)

    # طبقة الذكاء الاصطناعي (محدودة بأعلى النتائج لتظل سريعة)
    await p("شرح ذكي للنتائج")
    top = sorted(findings, key=lambda x: x.risk.get("score", 0), reverse=True)[:MAX_AI_FINDINGS]
    sem = asyncio.Semaphore(4)

    async def one(f):
        async with sem:
            try:
                f.ai = await ai.explain(f, meta)
            except Exception as e:
                f.ai = {"provider": "error", "error": str(e)[:120]}

    await asyncio.gather(*[one(f) for f in top])

    ordered = sort_findings(findings)
    scan = {
        "ok": True,
        "id": uuid.uuid4().hex[:12],
        "url": url,
        "host": host,
        "created": time.time(),
        "duration": round(time.time() - t0, 1),
        "mode_ar": "نشط (Nuclei)" if use_active else "سلبي",
        "mode": "active" if use_active else "passive",
        "meta": meta,
        "warnings": warnings,
        "findings": [f.to_dict() for f in ordered],
        "score": riskeng.site_score([f.to_dict() for f in ordered], criticality, exposure),
        "engine": {"engine_version": ENGINE_VERSION, "rule_version": RULE_VERSION,
                   "ai_provider": (ordered[0].ai.get("provider") if ordered and ordered[0].ai else "none"),
                   "sources": ["NVD", "FIRST EPSS", "CISA KEV", "Nuclei"]},
        "asset": {"criticality": criticality, "exposure": exposure},
        "verified": verified,
        "probed": res.get("probed", False),
    }
    return scan


@app.get("/api/health")
async def health():
    return {"ok": True, "service": "raqib", "version": "2.0", "self_hosted": SELF_HOSTED,
            "ai": "hf" if ai.HF_TOKEN else ("openai-compatible" if ai.AI_BASE else "knowledge-base")}


def current_user(request: Request):
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    uid = accounts.verify_token(auth.split(" ", 1)[1].strip(), SECRET)
    return uid


@app.post("/api/auth/signup")
async def api_signup(req: AuthReq, request: Request):
    ip = request.client.host if request.client else "?"
    rate_ok(ip)
    user, err = await accounts.signup(req.email, req.password)
    if not user:
        raise HTTPException(400, err or "تعذّر إنشاء الحساب")
    return {"user": user, "token": accounts.make_token(user["id"], SECRET)}


@app.post("/api/auth/login")
async def api_login(req: AuthReq, request: Request):
    ip = request.client.host if request.client else "?"
    rate_ok(ip)
    user = await accounts.login(req.email, req.password)
    if not user:
        raise HTTPException(401, "الإيميل أو الباسورد غلط")
    return {"user": user, "token": accounts.make_token(user["id"], SECRET)}


@app.get("/api/me")
async def api_me(request: Request):
    uid = current_user(request)
    if not uid:
        raise HTTPException(401, "مش مسجّل دخول")
    return {"user_id": uid}


@app.get("/api/verify/{host:path}")
async def verify_info(host: str):
    host = host.strip().lower()
    token = verify_token(host)
    ok, msg = await verify_ownership(host)
    return {"host": host, "token": token, "verified": ok, "message": msg,
            "methods": {
                "file": {"path": "/.well-known/raqib-verify.txt", "content": token,
                         "url": f"https://{host}/.well-known/raqib-verify.txt"},
                "dns": {"record": f"_raqib.{host}", "type": "TXT", "content": token}}}


@app.post("/api/scan")
async def start_scan(req: ScanReq, request: Request):
    ip = request.client.host if request.client else "?"
    rate_ok(ip)
    url, host, netloc = clean_target(req.url)
    if req.active:
        ok, msg = await verify_ownership(host, netloc)
        if not ok:
            raise HTTPException(403, "الفحص النشط محتاج إثبات ملكية النطاق أولًا. " + msg)
    scan = await execute_scan(url, host, netloc, req.active, req.criticality, req.exposure)
    scan["owner"] = current_user(request)
    if not scan.get("ok"):
        raise HTTPException(400, scan.get("error", "فشل الفحص"))
    if req.webhook.startswith("https://"):
        try:
            async with httpx.AsyncClient(timeout=10) as c:
                await c.post(req.webhook, json={
                    "event": "scan.completed", "host": host, "scan_id": scan["id"],
                    "risk": scan["score"].get("risk"), "grade": scan["score"].get("grade"),
                    "findings": len(scan["findings"]), "change": scan.get("change", {}),
                    "report": f"{os.environ.get('RAQIB_PUBLIC_URL','')}/api/scan/{scan['id']}/report",
                })
            scan["webhook_sent"] = True
        except Exception as e:
            scan["webhook_sent"] = False
    try:
        hist = await store.history(host, 1)
        scan["change"] = store.compare(hist[0] if hist else None, scan)
        scan["history_saved"] = await store.save(scan)
    except Exception as e:
        scan["history_saved"] = False
        scan["history_error"] = str(e)[:120]
    SCANS[scan["id"]] = scan
    try:
        (DATA / f"{scan['id']}.json").write_text(json.dumps(scan, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass
    return scan


@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str):
    s = SCANS.get(scan_id)
    if s:
        return s
    p = DATA / f"{scan_id}.json"
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    raise HTTPException(404, "الفحص مش موجود")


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
    headers = {"Content-Disposition": f'attachment; filename="raqib-{scan_id}.html"'} if download else {}
    return HTMLResponse(html, headers=headers)


@app.get("/api/history/{host:path}")
async def get_history(host: str, limit: int = 8):
    return {"host": host, "enabled": store.enabled(), "scans": await store.history(host, limit)}


@app.get("/api/scan/{scan_id}/pdf")
async def report_pdf(scan_id: str):
    s = SCANS.get(scan_id)
    if not s:
        p = DATA / f"{scan_id}.json"
        if p.exists():
            s = json.loads(p.read_text(encoding="utf-8"))
        else:
            raise HTTPException(404, "الفحص مش موجود")
    try:
        data = build_pdf(s)
    except Exception as e:
        raise HTTPException(500, f"تعذّر توليد PDF: {e}")
    return Response(content=data, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="raqib-{scan_id}.pdf"'})


@app.get("/api/scan/{scan_id}/json")
async def report_json(scan_id: str):
    s = SCANS.get(scan_id)
    if not s:
        p = DATA / f"{scan_id}.json"
        if p.exists():
            s = json.loads(p.read_text(encoding="utf-8"))
        else:
            raise HTTPException(404, "الفحص مش موجود")
    return JSONResponse(s, headers={"Content-Disposition": f'attachment; filename="raqib-{scan_id}.json"'})


@app.get("/", response_class=HTMLResponse)
async def index():
    return (BASE / "static" / "index.html").read_text(encoding="utf-8")


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots():
    return "User-agent: *\nDisallow: /api/\n"


app.mount("/static", StaticFiles(directory=str(BASE / "static"), check_dir=False), name="static")
