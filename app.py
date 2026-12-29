"""Raqib — منصة عربية لإدارة سطح الهجوم والمخاطر الأمنية.

Architecture (Modular Monolith):
  Control Plane   → المنظمات والصلاحيات، الأصول، التحقق من الملكية، الفحوصات، التقارير
  Scanning Plane  → الفحص السلبي + النشط + فحص الصلاحيات بين حسابين
  Intelligence    → NVD / EPSS / CISA KEV + محرك المخاطر + طبقة الـAI + ربط المعايير
"""
import asyncio, hashlib, hmac, json, os, time, uuid
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from scanner import (passive, active, feeds, ai, store, accounts, risk as riskeng,
                     orgs, exceptions, watchlist, assets, authscan, compliance, integrations, docs, oauth)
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
SECRET = os.environ.get("RAQIB_SECRET", "")
SECRET_SOURCE = "env" if SECRET else ""
SELF_HOSTED = os.environ.get("RAQIB_SELF_HOSTED", "0") == "1"
MAX_AI_FINDINGS = int(os.environ.get("RAQIB_MAX_AI", "8"))
CRON_SECRET = os.environ.get("RAQIB_CRON_SECRET", "")
PUBLIC = os.environ.get("RAQIB_PUBLIC_URL", "https://raqib-phi.vercel.app")

app = FastAPI(title="Raqib — منصة إدارة سطح الهجوم", version="3.0")


async def _load_secret():
    """مفتاح توقيع الجلسات: من البيئة، أو من مستودع البيانات الخاص. مفيش قيمة افتراضية."""
    global SECRET, SECRET_SOURCE
    if SECRET:
        SECRET_SOURCE = "env"
        return True
    try:
        d = await docs.load("secret.json", {})
        s = (d.get("secret") or "").strip()
        if len(s) >= 32:
            SECRET = s
            SECRET_SOURCE = "repo"
            return True
    except Exception:
        pass
    SECRET = ""
    SECRET_SOURCE = ""
    return False


@app.on_event("startup")
async def _startup_guard():
    ok = await _load_secret()
    if not ok:
        # مفيش مفتاح = مفيش توقيع = المنصة مش هتقبل تسجيل دخول بدل ما توقّع بمفتاح معروف
        print("RAQIB FATAL: signing secret missing — auth disabled", flush=True)


def require_secret():
    if not SECRET:
        raise HTTPException(503, "المنصة مش مضبوطة: مفتاح توقيع الجلسات ناقص. "
                                 "المسؤول لازم يضبط RAQIB_SECRET.")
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
    webhook: str = ""
    schedule: str = ""          # لو موجود: يضيف الأصل لقائمة المتابعة


class MemberReq(BaseModel):
    email: str
    role: str = "viewer"


class RoleReq(BaseModel):
    role: str


class OrgReq(BaseModel):
    name: str


class WatchReq(BaseModel):
    url: str
    schedule: str = "daily"
    criticality: str = "high"
    exposure: str = "public"
    alerts: dict = {}


class ExcReq(BaseModel):
    host: str
    finding_id: str
    title: str = ""
    severity: str = "medium"
    reason: str
    days: int = 30


class AuthzReq(BaseModel):
    url: str
    cookie_a: str = ""
    cookie_b: str = ""
    header_a: str = ""
    header_b: str = ""
    urls: list = []


class AssetReq(BaseModel):
    domain: str


class IntReq(BaseModel):
    kind: str
    config: dict
    name: str = ""


def verify_token(host: str) -> str:
    return hmac.new(SECRET.encode(), host.encode(), hashlib.sha256).hexdigest()[:32]


def clean_target(url: str):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()
    if not host or "." not in host:
        raise HTTPException(400, "اكتب نطاق صحيح، مثال: example.com")
    path = p.path or "/"
    if not path.endswith("/"):
        path = (path.rsplit("/", 1)[0] + "/") if "." in path.rsplit("/", 1)[-1] else path + "/"
    if os.environ.get("RAQIB_ALLOW_LOCAL") == "1":
        return f"{p.scheme}://{p.netloc}{path}", host, p.netloc
    if host.startswith(("localhost", "127.", "0.0.0.0", "169.254.", "::1")) or host.endswith(".local"):
        raise HTTPException(400, "الفحص على العناوين المحلية غير مسموح")
    return f"{p.scheme}://{p.netloc}{path}", host, p.netloc


def rate_ok(ip: str):
    now = time.time()
    hits = [t for t in RATE.get(ip, []) if now - t < 600]
    if len(hits) >= MAX_PER_10MIN:
        raise HTTPException(429, "عدد الفحوصات كتير من نفس الجهاز. استنى شوية وجرب تاني.")
    hits.append(now)
    RATE[ip] = hits


def site_base_path(url: str) -> str:
    """مسار الموقع جوه النطاق — مثال https://user.github.io/besh/ → /besh/"""
    p = urlparse(url)
    path = p.path or "/"
    if not path.endswith("/"):
        path = path.rsplit("/", 1)[0] + "/" if "." in path.rsplit("/", 1)[-1] else path + "/"
    return path


async def verify_ownership(host: str, netloc: str = None, base_path: str = "/"):
    try:
        v = await oauth.verified_host(host)
        if v:
            return True, f"تم التحقق من ملكية {host} بحساب GitHub ({v.get('repo')})"
    except Exception:
        pass
    token = verify_token(host)
    netloc = netloc or host
    base_path = base_path or "/"
    if not base_path.endswith("/"):
        base_path += "/"
    urls = [f"https://{netloc}{base_path}raqib-verify.txt",
            f"https://{netloc}/raqib-verify.txt",
            f"https://{netloc}/.well-known/raqib-verify.txt",
            f"http://{netloc}{base_path}raqib-verify.txt",
            f"http://{netloc}/raqib-verify.txt",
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


def apply_platform_context(host, findings, warnings):
    """لو النطاق تابع لمنصة مشتركة (github.io وغيره)، سجلات DNS مش في إيد صاحبه."""
    platform = passive.shared_platform(host)
    if not platform:
        return 0
    n = 0
    for f in findings:
        if f.category in ("headers", "tls", "server", "dns", "posture"):
            f.control = "hosting"
        if f.category == "posture" and f.owner_actionable:
            f.owner_actionable = False
            f.out_of_control = (f"سجلات النطاق الأساسي ({platform}) ملك المنصة المستضيفة، "
                                f"مش ملكك — مش هتقدر تعدّلها من عندك.")
            f.impact = f.out_of_control
            f.fix = ("مش في إيدك على استضافة مشتركة. الحل: دومين خاص بيك مربوط بالموقع، "
                     "وبعدها تقدر تفعّل DNSSEC وتضيف سجل CAA من لوحة مزوّد النطاق.")
        if f.category == "dns" and f.id.startswith("dns-") and f.severity != "info":
            f.owner_actionable = False
            f.out_of_control = (f"النطاق الأساسي {platform} مش ملكك — سجلات البريد وDNS "
                                f"مسؤولية المنصة اللي مستضيفة الموقع، مش مسؤوليتك.")
            f.severity = "info"
            f.impact = f.out_of_control
            f.fix = (f"مش هتقدر تضيف السجل ده من عندك. الحل الوحيد: دومين خاص بيك "
                     f"(مثال yourname.com) مربوط بالموقع، وبعدها تقدر تظبط SPF وDMARC وDNSSEC.")
            n += 1
    # هيدرز الأمان كمان مش بتتظبط من لوحة المنصة، بس جزء منها ممكن من داخل الصفحة
    h = 0
    for f in findings:
        if f.category == "headers":
            h += 1
            note = (" على {p} مفيش طريقة تضيف الهيدر ده من لوحة التحكم؛ ممكن تحقق جزء منه من داخل "
                    "الصفحة بـ<meta http-equiv>، أو تربط دومين خاص باستضافة تسمح بالهيدرز."
                    .replace("{p}", platform))
            if not f.fix.rstrip().endswith("."):
                f.fix = (f.fix or "").rstrip() + "."
            f.fix = f.fix + note
            f.out_of_control = (f"الهيدر بيتبعت من {platform} مش من كودك — الإصلاح الكامل محتاج "
                                f"دومين واستضافة تتحكم في الهيدرز.")
    if n:
        warnings.append(f"الموقع مستضاف على {platform}، و{n} ملاحظة DNS (SPF/DMARC) مش في إيدك — "
                        f"اتحسبت كمعلومة بس ومش داخلة في درجة الخطر.")
    if h:
        warnings.append(f"و{h} هيدر أمان بيتبعت من {platform} نفسه — تقدر تحقق جزء منه من داخل "
                        f"الصفحة، والباقي محتاج دومين واستضافة تتحكم في الهيدرز.")
    return n

async def verify_headers(resp_ok_headers, findings):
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


def current_user(request: Request):
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    return accounts.verify_token(auth.split(" ", 1)[1].strip(), SECRET)


async def ctx(request: Request, perm: str = None):
    """هوية + منظمة + دور + تحقق الصلاحية."""
    await _load_secret()
    uid = current_user(request)
    if not uid:
        raise HTTPException(401, "مش مسجّل دخول")
    user = await accounts.by_id(uid)
    if not user:
        raise HTTPException(401, "الحساب مش موجود")
    org = await orgs.ensure(uid, user["email"])
    if not org:
        raise HTTPException(500, "تعذّر تحميل المنظمة")
    role = await orgs.role_of(org, uid)
    if perm and not orgs.allowed(role, perm):
        raise HTTPException(403, f"الدور «{orgs.ROLE_AR.get(role, role)}» مالوش صلاحية: "
                                 f"{orgs.PERM_AR.get(perm, perm)}")
    return {"uid": uid, "user": user, "org": org, "role": role}


async def execute_scan(url, host, netloc, use_active, criticality="high", exposure="public",
                       progress=None, org_id=None, org_name=None):
    async def p(step):
        if progress:
            await progress(step)

    t0 = time.time()
    verified = False
    if use_active:
        verified = True
    else:
        try:
            verified, _msg = await verify_ownership(host, netloc, site_base_path(url))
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

    await p("تقييم وضع البنية التحتية والسحابة")
    posture = {}
    try:
        posture = await assets.posture(host, meta, allow_probe=verified)
        findings.extend(assets.posture_findings(posture))
    except Exception as e:
        warnings.append("تعذّر تقييم البنية التحتية: " + str(e)[:100])

    apply_platform_context(host, findings, warnings)

    await p("مطابقة NVD وEPSS وKEV")
    try:
        await feeds.enrich(findings)
    except Exception as e:
        warnings.append("تعذّر جلب بيانات NVD/EPSS: " + str(e)[:120])

    await p("تسجيل الأدلة ومستوى الثقة")
    for f in findings:
        rechecked = bool(f.verification.get("still_missing") or f.verification.get("rechecked"))
        deterministic = f.category in ("headers", "tls", "cookies", "dns", "exposure", "posture")
        f.confidence = confidence_for(deterministic, rechecked or f.category in ("exposure", "secrets", "firebase", "authz"))
        f.evidence_record = make_evidence(
            test_id=f.id,
            request_desc=f"GET {(meta.get('final_url') or url)} [{f.category}]",
            response_excerpt=f.evidence,
            status_code=meta.get("status"),
            headers={"server": meta.get("server", ""), "content-type": meta.get("content_type", "")},
        )

    await p("حساب المخاطر")
    for f in findings:
        f.risk = riskeng.finding_risk(f, asset_criticality=criticality, exposure=exposure, confidence=f.confidence)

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

    exc_n = 0
    if org_id:
        try:
            exc_n, _ = await exceptions.apply_to(findings, org_id, host)
        except Exception:
            exc_n = 0

    compliance.enrich(findings)
    ordered = sort_findings(findings)
    dicts = [f.to_dict() for f in ordered]
    score = riskeng.site_score([d for d in dicts
                                if d.get("status") != "accepted_risk"
                                and d.get("owner_actionable", True)],
                               criticality, exposure)
    if exc_n:
        score["excluded"] = exc_n
    ooc = [d for d in dicts if not d.get("owner_actionable", True)]
    if ooc:
        score["out_of_control"] = len(ooc)
    owner_only = [d for d in dicts if d.get("control", "owner") == "owner"
                  and d.get("status") != "accepted_risk"]
    hosting_only = [d for d in dicts if d.get("control") == "hosting"
                    and d.get("status") != "accepted_risk"]
    o = riskeng.site_score(owner_only, criticality, exposure)
    h = riskeng.site_score(hosting_only, criticality, exposure)
    score["owner_risk"] = o.get("risk")
    score["owner_grade"] = o.get("grade")
    score["owner_counts"] = o.get("counts", {})
    score["owner_count"] = len(owner_only)
    score["hosting_risk"] = h.get("risk")
    score["hosting_grade"] = h.get("grade")
    score["hosting_count"] = len(hosting_only)
    scan_platform = passive.shared_platform(host)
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
        "findings": dicts,
        "score": score,
        "posture": posture,
        "recon": res.get("recon", {}),
        "compliance_summary": compliance.summary(dicts),
        "exceptions_applied": exc_n,
        "platform": scan_platform,
        "org": org_id,
        "org_name": org_name,
        "engine": {"engine_version": ENGINE_VERSION, "rule_version": RULE_VERSION,
                   "ai_provider": (ordered[0].ai.get("provider") if ordered and ordered[0].ai else "none"),
                   "sources": ["NVD", "FIRST EPSS", "CISA KEV", "Nuclei", "crt.sh", "OWASP ASVS/WSTG", "CWE"]},
        "asset": {"criticality": criticality, "exposure": exposure},
        "verified": verified,
        "probed": res.get("probed", False),
    }
    return scan


def ai_label():
    if ai.AI_BASE:
        return "gemini" if "generativelanguage" in ai.AI_BASE else "openai-compatible"
    return "hf" if ai.HF_TOKEN else "knowledge-base"


@app.get("/api/health")
async def health():
    return {"ok": True, "service": "raqib", "version": "3.0", "self_hosted": SELF_HOSTED,
            "ai": ai_label(), "ai_model": os.environ.get("RAQIB_AI_MODEL", ""),
            "keys": len(ai.AI_KEYS), "storage": "github" if store.enabled() else "local",
            "orgs": True, "rbac": True,
            "secret_source": SECRET_SOURCE or "missing",
            "auth": "ok" if SECRET else "disabled-no-secret"}


# ---------------------------- الحسابات والمنظمات ----------------------------

@app.post("/api/auth/signup")
async def api_signup(req: AuthReq, request: Request):
    await _load_secret()
    require_secret()
    ip = request.client.host if request.client else "?"
    rate_ok(ip)
    user, err = await accounts.signup(req.email, req.password)
    if not user:
        raise HTTPException(400, err or "تعذّر إنشاء الحساب")
    org = await orgs.ensure(user["id"], user["email"])
    return {"user": user, "token": accounts.make_token(user["id"], SECRET),
            "org": (await orgs.public(org))}


@app.post("/api/auth/login")
async def api_login(req: AuthReq, request: Request):
    await _load_secret()
    require_secret()
    ip = request.client.host if request.client else "?"
    rate_ok(ip)
    user = await accounts.login(req.email, req.password)
    if not user:
        raise HTTPException(401, "الإيميل أو الباسورد غلط")
    org = await orgs.ensure(user["id"], user["email"])
    return {"user": user, "token": accounts.make_token(user["id"], SECRET),
            "org": (await orgs.public(org))}


@app.get("/api/me")
async def api_me(request: Request):
    await _load_secret()
    c = await ctx(request)
    org = c["org"]
    role = c["role"]
    return {"user": c["user"], "org": await orgs.public(org), "role": role,
            "role_ar": orgs.ROLE_AR.get(role, role), "perms": orgs.perms_for(role),
            "perm_labels": orgs.PERM_AR, "can": {p: orgs.allowed(role, p) for p in orgs.PERMS}}


@app.patch("/api/org")
async def api_org_rename(req: OrgReq, request: Request):
    c = await ctx(request, "org:manage")
    org = await orgs.rename(c["org"]["id"], req.name)
    return {"org": await orgs.public(org)}


@app.post("/api/org/members")
async def api_member_add(req: MemberReq, request: Request):
    c = await ctx(request, "member:manage")
    target = await accounts.by_email(req.email)
    if not target:
        raise HTTPException(404, "مفيش حساب بالإيميل ده. لازم يعمل حساب الأول على المنصة.")
    if req.role == "owner":
        raise HTTPException(400, "مينفعش تضيف مالك تاني. استخدم نقل الملكية.")
    org, err = await orgs.add_member(c["org"]["id"], target["id"], target["email"], req.role)
    if err:
        raise HTTPException(400, err)
    return {"org": await orgs.public(org)}


@app.patch("/api/org/members/{uid}")
async def api_member_role(uid: str, req: RoleReq, request: Request):
    c = await ctx(request, "member:manage")
    if uid == c["uid"]:
        raise HTTPException(400, "مينفعش تغيّر دورك بنفسك")
    org, err = await orgs.set_role(c["org"]["id"], uid, req.role)
    if err:
        raise HTTPException(400, err)
    return {"org": await orgs.public(org)}


@app.delete("/api/org/members/{uid}")
async def api_member_remove(uid: str, request: Request):
    c = await ctx(request, "member:manage")
    org, err = await orgs.remove_member(c["org"]["id"], uid)
    if err:
        raise HTTPException(400, err)
    return {"org": await orgs.public(org)}


# ---------------------------- الفحص ----------------------------

@app.get("/api/verify/{host:path}")
async def verify_info(host: str):
    raw = host.strip().lower().replace("https://", "").replace("http://", "")
    base_path = "/"
    if "/" in raw:
        netloc, rest = raw.split("/", 1)
        base_path = "/" + rest
        if not base_path.endswith("/"):
            base_path = base_path.rsplit("/", 1)[0] + "/" if "." in base_path.rsplit("/", 1)[-1] else base_path + "/"
        host = netloc
    else:
        host = raw
    token = verify_token(host)
    ok, msg = await verify_ownership(host, None, base_path)
    return {"host": host, "base_path": base_path, "token": token, "verified": ok, "message": msg,
            "methods": {
                "file": {"path": f"{base_path}raqib-verify.txt", "content": token,
                         "url": f"https://{host}{base_path}raqib-verify.txt",
                         "alt_paths": ["/raqib-verify.txt", "/.well-known/raqib-verify.txt"],
                         "note": "على GitHub Pages: حط الملف في جذر الريبو باسم raqib-verify.txt "
                                 "وخليه باين (مش مخفي) — بيظهر على /raqib-verify.txt فورًا."},
                "dns": {"record": f"_raqib.{host}", "type": "TXT", "content": token}}}


@app.post("/api/scan")
async def start_scan(req: ScanReq, request: Request):
    ip = request.client.host if request.client else "?"
    rate_ok(ip)
    url, host, netloc = clean_target(req.url)
    c = None
    if current_user(request):
        c = await ctx(request, "scan:run")
    if req.active:
        if not c or not orgs.allowed(c["role"], "scan:active"):
            raise HTTPException(403, "الفحص النشط محتاج تسجيل دخول بدور محلل أو أعلى.")
        ok, msg = await verify_ownership(host, netloc, site_base_path(url))
        if not ok:
            raise HTTPException(403, "الفحص النشط محتاج إثبات ملكية النطاق أولًا. " + msg)
    scan = await execute_scan(url, host, netloc, req.active, req.criticality, req.exposure,
                              org_id=(c or {}).get("org", {}).get("id"),
                              org_name=(c or {}).get("org", {}).get("name"))
    scan["owner"] = (c or {}).get("uid")
    if not scan.get("ok"):
        raise HTTPException(400, scan.get("error", "فشل الفحص"))
    try:
        hist = await store.history(host, 2)
        scan["change"] = store.compare(hist[0] if hist else None, scan)
        scan["trend"] = [{"created": x.get("created"),
                          "risk": (x.get("score") or {}).get("owner_risk",
                                   (x.get("score") or {}).get("risk"))}
                         for x in reversed(hist)]
        scan["history_saved"] = await store.save(scan)
    except Exception as e:
        scan["history_saved"] = False
        scan["history_error"] = str(e)[:120]

    if c:
        try:
            await watchlist.touch(c["org"]["id"], host, scan)
            if req.schedule:
                await watchlist.upsert(c["org"]["id"], host, url, req.criticality, req.exposure,
                                       req.schedule, {}, c["uid"])
            if req.webhook.startswith("https://") or scan.get("change", {}).get("new"):
                scan["integrations"] = await integrations.deliver(c["org"]["id"], scan)
        except Exception as e:
            scan["integration_error"] = str(e)[:120]

    if req.webhook.startswith("https://"):
        try:
            async with httpx.AsyncClient(timeout=10) as hc:
                await hc.post(req.webhook, json={
                    "event": "scan.completed", "host": host, "scan_id": scan["id"],
                    "risk": scan["score"].get("risk"), "grade": scan["score"].get("grade"),
                    "findings": len(scan["findings"]), "change": scan.get("change", {}),
                    "report": f"{os.environ.get('RAQIB_PUBLIC_URL','')}/api/scan/{scan['id']}/report",
                })
            scan["webhook_sent"] = True
        except Exception:
            scan["webhook_sent"] = False

    SCANS[scan["id"]] = scan
    try:
        (DATA / f"{scan['id']}.json").write_text(json.dumps(scan, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass
    return scan


def load_scan(scan_id):
    s = SCANS.get(scan_id)
    if s:
        return s
    p = DATA / f"{scan_id}.json"
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return None


@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str):
    s = load_scan(scan_id)
    if not s:
        raise HTTPException(404, "الفحص مش موجود")
    return s


@app.get("/api/scan/{scan_id}/report", response_class=HTMLResponse)
async def report(scan_id: str, view: str = "tech", download: int = 0):
    s = load_scan(scan_id)
    if not s:
        raise HTTPException(404, "الفحص مش موجود")
    html = build_report(s, "exec" if view.startswith("exec") else "tech")
    suffix = "exec" if view.startswith("exec") else "tech"
    headers = {"Content-Disposition": f'attachment; filename="raqib-{scan_id}-{suffix}.html"'} if download else {}
    return HTMLResponse(html, headers=headers)


@app.get("/api/scan/{scan_id}/pdf")
async def report_pdf(scan_id: str, view: str = "tech"):
    s = load_scan(scan_id)
    if not s:
        raise HTTPException(404, "الفحص مش موجود")
    v = "exec" if view.startswith("exec") else "tech"
    try:
        data = build_pdf(s, v)
    except Exception as e:
        raise HTTPException(500, f"تعذّر توليد PDF: {e}")
    return Response(content=data, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="raqib-{scan_id}-{v}.pdf"'})


@app.get("/api/scan/{scan_id}/json")
async def report_json(scan_id: str):
    s = load_scan(scan_id)
    if not s:
        raise HTTPException(404, "الفحص مش موجود")
    return JSONResponse(s, headers={"Content-Disposition": f'attachment; filename="raqib-{scan_id}.json"'})


@app.get("/api/scan/{scan_id}/sarif")
async def report_sarif(scan_id: str):
    s = load_scan(scan_id)
    if not s:
        raise HTTPException(404, "الفحص مش موجود")
    return JSONResponse(integrations.sarif(s),
                        headers={"Content-Disposition": f'attachment; filename="raqib-{scan_id}.sarif"'})


@app.post("/api/scan/authz")
async def scan_authz(req: AuthzReq, request: Request):
    c = await ctx(request, "scan:authz")
    url, host, netloc = clean_target(req.url)
    ok, msg = await verify_ownership(host, netloc, site_base_path(url))
    if not ok:
        raise HTTPException(403, "فحص الصلاحيات محتاج إثبات ملكية النطاق أولًا. " + msg)

    def sess(cookie, header):
        s = {}
        if cookie:
            s["Cookie"] = cookie
        if header:
            s["Authorization"] = header if " " in header else "Bearer " + header
        return s

    res = await authscan.run_authz(url, sess(req.cookie_a, req.header_a),
                                   sess(req.cookie_b, req.header_b), req.urls or None)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error", "تعذّر الفحص"))
    findings = res["findings"]
    for f in findings:
        f.risk = riskeng.finding_risk(f, "high", "authenticated", f.confidence)
        f.evidence_record = make_evidence(test_id=f.id, request_desc="GET " + url,
                                          response_excerpt=f.evidence, status_code=200)
        try:
            f.ai = await ai.explain(f, {})
        except Exception:
            f.ai = {}
    compliance.enrich(findings)
    return {"ok": True, "host": host, "tested": res["tested"], "targets": res["targets"],
            "findings": [f.to_dict() for f in findings],
            "score": riskeng.site_score([f.to_dict() for f in findings], "high", "authenticated")}


@app.get("/api/history/{host:path}")
async def get_history(host: str, limit: int = 8):
    return {"host": host, "enabled": store.enabled(), "scans": await store.history(host, limit)}


# ---------------------------- الأصول وقائمة المتابعة ----------------------------

@app.get("/api/assets")
async def api_assets(request: Request):
    c = await ctx(request, "org:read")
    d = await docs.load("assets.json", {"items": []})
    items = [i for i in d.get("items", []) if i.get("org") == c["org"]["id"]]
    items.sort(key=lambda x: x.get("last_seen", 0), reverse=True)
    return {"count": len(items), "assets": items}


@app.post("/api/assets/discover")
async def api_assets_discover(req: AssetReq, request: Request):
    c = await ctx(request, "asset:manage")
    domain = req.domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    if "." not in domain:
        raise HTTPException(400, "اكتب نطاق صحيح")
    res = await assets.discover(domain)
    now = int(time.time())
    org_id = c["org"]["id"]

    def apply(d):
        items = d.setdefault("items", [])
        index = {(i.get("org"), i.get("host")): i for i in items}
        for h in res["hosts"]:
            key = (org_id, h["host"])
            row = index.get(key)
            if row:
                row.update({"last_seen": now, "status": h["status"], "server": h["server"],
                            "title": h["title"], "provider": h["provider"], "alive": h["alive"]})
            else:
                items.append({"org": org_id, "host": h["host"], "first_seen": now, "last_seen": now,
                              "status": h["status"], "server": h["server"], "title": h["title"],
                              "provider": h["provider"], "alive": h["alive"], "domain": domain})
        return d

    await docs.mutate("assets.json", apply, f"assets {domain}")
    return res


@app.get("/api/watchlist")
async def api_watch_list(request: Request):
    c = await ctx(request, "org:read")
    return {"items": await watchlist.list_for(c["org"]["id"]),
            "schedules": [{"id": k, "ar": v} for k, v in watchlist.SCHEDULE_AR.items()]}


@app.post("/api/watchlist")
async def api_watch_add(req: WatchReq, request: Request):
    c = await ctx(request, "watchlist:manage")
    url, host, netloc = clean_target(req.url)
    item, err = await watchlist.upsert(c["org"]["id"], host, url, req.criticality, req.exposure,
                                       req.schedule, req.alerts, c["uid"])
    if err:
        raise HTTPException(400, err)
    return {"item": item, "items": await watchlist.list_for(c["org"]["id"])}


@app.patch("/api/watchlist/{host}")
async def api_watch_patch(host: str, req: dict, request: Request):
    c = await ctx(request, "watchlist:manage")
    items = await watchlist.update(c["org"]["id"], host,
                                   schedule=req.get("schedule"), paused=req.get("paused"),
                                   alerts=req.get("alerts"))
    return {"items": items}


@app.post("/api/watchlist/{host}/run")
async def api_watch_run(host: str, request: Request):
    c = await ctx(request, "watchlist:manage")
    items = [i for i in await watchlist.list_for(c["org"]["id"]) if i["host"] == host]
    if not items:
        raise HTTPException(404, "الأصل مش في قائمة المتابعة")
    it = items[0]
    scan = await execute_scan(it["url"], host, host, False, it.get("criticality", "high"),
                              it.get("exposure", "public"), org_id=c["org"]["id"],
                              org_name=c["org"].get("name"))
    if not scan.get("ok"):
        raise HTTPException(400, scan.get("error", "فشل الفحص"))
    try:
        hist = await store.history(host, 2)
        scan["change"] = store.compare(hist[0] if hist else None, scan)
        scan["history_saved"] = await store.save(scan)
    except Exception:
        scan["history_saved"] = False
    SCANS[scan["id"]] = scan
    try:
        (DATA / f"{scan['id']}.json").write_text(json.dumps(scan, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass
    await watchlist.touch(c["org"]["id"], host, scan)
    ch = scan.get("change") or {}
    prev, now = ch.get("risk_prev"), ch.get("risk_now")
    if ch.get("new") or (prev is not None and now is not None and now - prev >= 5):
        try:
            scan["integrations"] = await integrations.deliver(c["org"]["id"], scan,
                                                              "تغيير أمني في الفحص المجدول")
        except Exception:
            pass
    return {"scan": scan, "items": await watchlist.list_for(c["org"]["id"])}


@app.delete("/api/watchlist/{host}")
async def api_watch_del(host: str, request: Request):
    c = await ctx(request, "watchlist:manage")
    return {"items": await watchlist.remove(c["org"]["id"], host)}


# ---------------------------- الاستثناءات ----------------------------

@app.get("/api/exceptions")
async def api_exc_list(request: Request, host: str = ""):
    c = await ctx(request, "org:read")
    return {"items": await exceptions.list_for(c["org"]["id"], host or None)}


@app.post("/api/exceptions")
async def api_exc_add(req: ExcReq, request: Request):
    c = await ctx(request, "exception:manage")
    item, err = await exceptions.add(c["org"]["id"], req.host.strip().lower(), req.finding_id,
                                     req.title, req.severity, req.reason, req.days, c["uid"])
    if err:
        raise HTTPException(400, err)
    return {"item": item, "items": await exceptions.list_for(c["org"]["id"])}


@app.delete("/api/exceptions/{exc_id}")
async def api_exc_revoke(exc_id: str, request: Request):
    c = await ctx(request, "exception:manage")
    items, err = await exceptions.revoke(c["org"]["id"], exc_id)
    if err:
        raise HTTPException(400, err)
    return {"items": items}


# ---------------------------- التكاملات ----------------------------

@app.get("/api/integrations")
async def api_int_list(request: Request):
    c = await ctx(request, "org:read")
    return {"items": await integrations.list_for(c["org"]["id"]),
            "kinds": [{"id": k, "ar": v} for k, v in integrations.KINDS.items()]}


@app.post("/api/integrations")
async def api_int_add(req: IntReq, request: Request):
    c = await ctx(request, "integration:manage")
    item, err = await integrations.upsert(c["org"]["id"], req.kind, req.config, req.name)
    if err:
        raise HTTPException(400, err)
    return {"item": {"id": item["id"], "kind": item["kind"]},
            "items": await integrations.list_for(c["org"]["id"])}


@app.delete("/api/integrations/{iid}")
async def api_int_del(iid: str, request: Request):
    c = await ctx(request, "integration:manage")
    return {"items": await integrations.remove(c["org"]["id"], iid)}


@app.post("/api/integrations/test")
async def api_int_test(request: Request):
    c = await ctx(request, "integration:manage")
    demo = {"id": "demo", "host": "example.com", "created": time.time(),
            "score": {"risk": 42.0, "grade": "خطر متوسط", "counts": {"high": 1, "medium": 2}},
            "findings": []}
    return {"results": await integrations.deliver(c["org"]["id"], demo, "رسالة تجربة من رَاقِب")}


# ---------------------------- الفحص المجدول (Cron) ----------------------------

def cron_ok(request: Request):
    given = request.headers.get("x-raqib-cron", "")
    if CRON_SECRET and hmac.compare_digest(given, CRON_SECRET):
        return True
    auth = request.headers.get("authorization", "")
    tok = os.environ.get("RAQIB_GH_TOKEN", "")
    return bool(tok and auth.lower().startswith("bearer ") and hmac.compare_digest(auth.split(" ", 1)[1], tok))


@app.get("/api/cron/due")
async def cron_due(request: Request):
    if not cron_ok(request):
        raise HTTPException(401, "مفتاح الفحص المجدول غلط")
    items = await watchlist.due()
    return {"due": len(items), "items": [{"host": i["host"], "org": i["org"],
                                          "schedule": i["schedule"]} for i in items]}


@app.post("/api/cron/run")
async def cron_run(request: Request, limit: int = 1, force: int = 0):
    if not cron_ok(request):
        raise HTTPException(401, "مفتاح الفحص المجدول غلط")
    items = await watchlist.all_items() if force else await watchlist.due()
    out = []
    for it in items[:max(1, limit)]:
        org = await orgs.get(it["org"])
        scan = await execute_scan(it["url"], it["host"], it["host"], False,
                                  it.get("criticality", "high"), it.get("exposure", "public"),
                                  org_id=it["org"], org_name=(org or {}).get("name"))
        if not scan.get("ok"):
            out.append({"host": it["host"], "ok": False, "error": scan.get("error")})
            continue
        try:
            hist = await store.history(it["host"], 2)
            scan["change"] = store.compare(hist[0] if hist else None, scan)
            scan["history_saved"] = await store.save(scan)
        except Exception:
            scan["history_saved"] = False
        SCANS[scan["id"]] = scan
        try:
            (DATA / f"{scan['id']}.json").write_text(json.dumps(scan, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass
        await watchlist.touch(it["org"], it["host"], scan)
        ch = scan.get("change") or {}
        prev, now = ch.get("risk_prev"), ch.get("risk_now")
        changed = bool(ch.get("new")) or (prev is not None and now is not None and now - prev >= 5)
        sent = []
        if changed:
            try:
                sent = await integrations.deliver(it["org"], scan, "تغيير أمني في الفحص المجدول")
            except Exception:
                sent = []
        out.append({"host": it["host"], "ok": True, "scan_id": scan["id"],
                    "risk": (scan.get("score") or {}).get("risk"), "change": ch,
                    "changed": changed, "alerts": sent})
    return {"ran": len(out), "results": out, "remaining": max(0, len(items) - len(out))}



# ---------------------------- التحقق بحساب GitHub ----------------------------

def _page(title, body, accent="#2f81f7"):
    return f"""<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<style>body{{background:#0b1016;color:#e8eef6;font-family:"Segoe UI",system-ui,sans-serif;
max-width:34rem;margin:4rem auto;padding:0 1rem;line-height:1.9}}
h1{{font-size:1.3rem}}a.btn,button{{display:inline-block;background:{accent};color:#fff;border:0;
border-radius:10px;padding:.6rem 1.1rem;text-decoration:none;font-size:.95rem;cursor:pointer;margin:.25rem}}
.card{{border:1px solid #233040;border-radius:12px;padding:.8rem 1rem;margin:.6rem 0;background:#121a23;
display:flex;justify-content:space-between;gap:1rem;align-items:center;flex-wrap:wrap}}
.muted{{color:#8fa3b8;font-size:.85rem}}code{{direction:ltr;display:inline-block}}</style></head>
<body><h1>{title}</h1>{body}</body></html>"""



@app.get("/api/auth/github/device")
async def gh_device(host: str = "", site: str = ""):
    await _load_secret()
    require_secret()
    """بدء التحقق بحساب GitHub بكود — من غير سر تطبيق ولا ملف."""
    cfg = await oauth.config()
    if not cfg.get("client_id"):
        raise HTTPException(503, "التحقق بحساب GitHub مش متفعّل على السيرفر لسه.")
    d, err = await oauth.device_start(cfg["client_id"])
    if err:
        raise HTTPException(400, err)
    state = oauth.sign({"device": d["device_code"], "host": (host or "").strip().lower(),
                        "site": site or "", "ts": int(time.time())}, SECRET)
    return {"user_code": d.get("user_code"), "verification_uri": d.get("verification_uri"),
            "expires_in": d.get("expires_in"), "interval": d.get("interval", 5), "state": state}


@app.get("/api/auth/github/poll")
async def gh_poll(state: str = ""):
    await _load_secret()
    require_secret()
    data = oauth.unsign(state, SECRET)
    if not data:
        return {"status": "expired"}
    cfg = await oauth.config()
    token, err = await oauth.device_poll(cfg["client_id"], data.get("device", ""))
    if not token:
        return {"status": "pending" if err in ("authorization_pending", "slow_down") else "error",
                "detail": err}
    res, err2 = await oauth.user_repos(token)
    if err2:
        return {"status": "error", "detail": err2}
    host = data.get("host", "")
    site = (data.get("site") or "").rstrip("/")
    match = None
    for r in res["repos"]:
        if site and r["url"].rstrip("/") == site:
            match = r
            break
    if not match and host:
        for r in res["repos"]:
            if urlparse(r["url"]).netloc.lower() == host:
                match = r
                break
    if not match:
        return {"status": "no_match", "login": res.get("login"),
                "repos": [r["name"] for r in res["repos"]][:10]}
    await oauth.save_verification(host, match["repo"], res.get("login", ""), host)
    return {"status": "verified", "repo": match["repo"], "login": res.get("login"),
            "host": host, "site": match["url"]}

@app.get("/api/auth/github/start")
async def gh_start(host: str = "", site: str = "", back: str = "/"):
    await _load_secret()
    require_secret()
    cfg = await oauth.config()
    if not cfg.get("client_id"):
        return HTMLResponse(_page("التحقق بحساب GitHub مش متفعّل",
                                  "<p class='muted'>السيرفر لسه محتاج إعداد تطبيق GitHub. "
                                  "استخدم ملف التحقق أو سجل DNS لحد ما يتظبط.</p>"), status_code=503)
    state = oauth.sign({"host": (host or "").strip().lower(), "site": site or "",
                        "back": back or "/", "ts": int(time.time())}, SECRET)
    return RedirectResponse(oauth.authorize_url(cfg["client_id"], state,
                                                PUBLIC + "/api/auth/github/callback"),
                            status_code=302)


@app.get("/api/auth/github/callback")
async def gh_callback(code: str = "", state: str = "", error: str = ""):
    await _load_secret()
    if error:
        return HTMLResponse(_page("تم إلغاء الربط",
                                  "<p class='muted'>مفيش تغيير حصل. تقدر تجرب تاني في أي وقت.</p>"
                                  "<a class='btn' href='/'>رجوع للمنصة</a>"))
    data = oauth.unsign(state, SECRET)
    if not data:
        return HTMLResponse(_page("الطلب انتهت صلاحيته",
                                  "<p class='muted'>افتح التحقق من صفحة الفحص تاني.</p>"
                                  "<a class='btn' href='/'>رجوع للمنصة</a>"), status_code=400)
    cfg = await oauth.config()
    res, err = await oauth.exchange(cfg["client_id"], cfg["client_secret"], code,
                                    PUBLIC + "/api/auth/github/callback")
    if err:
        return HTMLResponse(_page("تعذّر التحقق", f"<p class='muted'>{err}</p>"
                                  "<a class='btn' href='/'>رجوع للمنصة</a>"), status_code=400)
    site = (data.get("site") or "").rstrip("/")
    items = []
    for r in res["repos"]:
        match = r["url"].rstrip("/") == site
        payload = oauth.sign({"host": data["host"], "repo": r["repo"], "url": r["url"],
                              "login": res["login"], "ts": int(time.time())}, SECRET)
        items.append(
            f"<div class='card'><div><b>{r['name']}</b>"
            f"<div class='muted'><code>{r['url']}</code></div></div>"
            f"<form method='post' action='/api/auth/github/claim'>"
            f"<input type='hidden' name='payload' value='{payload}'>"
            f"<button>{'أكّد ملكية الموقع ده' if match else 'اختيار'}</button></form></div>")
    body = (f"<p class='muted'>دخلت كـ <b>{res['login']}</b>. اختر المستودع اللي بينشر الموقع "
            f"اللي بتفحصه — مفيش ملف هتحتاج تحطه.</p>" + ("".join(items) if items else
            "<p class='muted'>مفيش مستودعات فيها GitHub Pages في حسابك.</p>"))
    return HTMLResponse(_page("اختر المستودع", body))


@app.post("/api/auth/github/claim")
async def gh_claim(request: Request):
    form = await request.form()
    data = oauth.unsign(str(form.get("payload", "")), SECRET)
    if not data:
        return HTMLResponse(_page("الطلب انتهت صلاحيته", "<a class='btn' href='/'>رجوع</a>"),
                            status_code=400)
    host = (data.get("host") or "").lower()
    url = (data.get("url") or "").rstrip("/")
    if urlparse(url).netloc.lower() != host:
        return HTMLResponse(_page("المستودع مش بيطابق الموقع",
                                  "<p class='muted'>المستودع اللي اخترته بينشر موقع تاني. "
                                  "اختر المستودع اللي بيطلع نفس النطاق.</p>"
                                  "<a class='btn' href='/'>رجوع</a>"), status_code=400)
    if host:
        await oauth.save_verification(host, data.get("repo", ""), data.get("login", ""), host)
    return HTMLResponse(_page(
        "تم التحقق ✅",
        f"<p class='muted'>الموقع <code>{url}</code> بقى متحقّق من ملكيته بحساب GitHub "
        f"({data.get('repo')}). الفحص المعمّق اتفعّل.</p>"
        "<p><a class='btn' href='/#scan'>ارجع واعمل فحص</a></p>"))


@app.post("/api/oauth/configure")
async def oauth_configure(request: Request):
    """إعداد تطبيق GitHub — محمي بتوكن المستودع."""
    if not cron_ok(request):
        raise HTTPException(401, "غير مصرّح")
    body = await request.json()
    cfg = await oauth.save_config(body.get("client_id", ""), body.get("client_secret", ""))
    return {"saved": bool(cfg.get("client_id")), "source": cfg.get("source")}


# ---------------------------- الواجهة ----------------------------

@app.get("/", response_class=HTMLResponse)
async def index():
    return (BASE / "static" / "index.html").read_text(encoding="utf-8")


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots():
    return "User-agent: *\nDisallow: /api/\n"


app.mount("/static", StaticFiles(directory=str(BASE / "static"), check_dir=False), name="static")
