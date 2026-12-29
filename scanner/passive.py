"""الفحص السلبي: بيقرأ اللي الموقع بيقوله عن نفسه من غير أي محاولة اختراق."""
import asyncio, hashlib, json, re, socket, ssl, datetime, secrets
from urllib.parse import urlparse, urljoin

import httpx

from .models import Finding
from .registry import Ctx, run_plugins

UA = "Raqib-Scanner/1.0 (security self-check; +https://github.com/minasar326-rgb/raqib)"
TIMEOUT = 12.0
MAX_JS = 8

EXPOSED_PATHS = [
    ("/.git/config", "critical", "ملف إعدادات Git مكشوف", "بيقدر أي حد ينزّل الكود المصدري كامل ويدوّر على أسرار جواه."),
    ("/.git/HEAD", "high", "مجلد Git مكشوف", "بيسمح بإعادة بناء المستودع وسحب الكود المصدري."),
    ("/.env", "critical", "ملف .env مكشوف", "فيه عادةً مفاتيح API وكلمات سر قواعد البيانات."),
    ("/.env.local", "critical", "ملف .env.local مكشوف", "مفاتيح وأسرار بيئة التطوير."),
    ("/.env.production", "critical", "ملف .env.production مكشوف", "مفاتيح الإنتاج (الأخطر)."),
    ("/config.php.bak", "high", "نسخة احتياطية من config.php", "بتكشف بيانات الاتصال بقاعدة البيانات."),
    ("/wp-config.php.bak", "high", "نسخة احتياطية من wp-config.php", "بتكشف بيانات قاعدة بيانات ووردبريس."),
    ("/backup.zip", "high", "أرشيف نسخة احتياطية مكشوف", "غالبًا فيه الكود وقاعدة البيانات."),
    ("/backup.sql", "high", "نسخة SQL مكشوفة", "قاعدة البيانات كاملة بأي بيانات حساسة."),
    ("/db.sql", "high", "ملف قاعدة بيانات مكشوف", "قاعدة البيانات كاملة."),
    ("/server-status", "medium", "صفحة server-status مكشوفة", "بتكشف روابط داخلية وإحصائيات السيرفر."),
    ("/phpinfo.php", "medium", "صفحة phpinfo مكشوفة", "بتكشف إصدارات ومسارات وإعدادات السيرفر."),
    ("/.DS_Store", "low", "ملف .DS_Store مكشوف", "بيكشف أسماء ملفات ومجلدات داخلية."),
    ("/composer.lock", "low", "ملف composer.lock مكشوف", "بيكشف إصدارات المكتبات (يسهّل استهداف ثغرات معروفة)."),
    ("/package-lock.json", "low", "ملف package-lock.json مكشوف", "بيكشف إصدارات الحزم المستخدمة."),
]

LISTING_DIRS = ["/uploads/", "/files/", "/backup/", "/images/", "/assets/", "/data/"]

SECRET_PATTERNS = [
    ("google_api_key", r"AIza[0-9A-Za-z\-_]{35}", "مفتاح Google API", "high"),
    ("aws_access_key", r"AKIA[0-9A-Z]{16}", "مفتاح AWS Access Key", "critical"),
    ("stripe_live", r"sk_live_[0-9a-zA-Z]{20,}", "مفتاح Stripe الحقيقي", "critical"),
    ("github_token", r"gh[pousr]_[A-Za-z0-9]{30,}", "توكن GitHub", "critical"),
    ("slack_token", r"xox[baprs]-[0-9A-Za-z\-]{10,}", "توكن Slack", "high"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "مفتاح خاص (Private Key)", "critical"),
    ("sendgrid", r"SG\.[0-9A-Za-z\-_]{20,}\.[0-9A-Za-z\-_]{20,}", "مفتاح SendGrid", "high"),
    ("generic_secret", r"(?i)[\"']?(?:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|password)[\"']?\s*[:=]\s*[\"'][^\"'\s]{16,}[\"']", "سر مكتوب داخل الجافاسكريبت", "medium"),
]

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "medium", "بيجبر المتصفح يستخدم HTTPS دايمًا ويمنع الهبوط لـHTTP."),
    "content-security-policy": ("CSP", "medium", "بيمنع تنفيذ سكربتات غريبة ويقلل أثر XSS."),
    "x-frame-options": ("X-Frame-Options", "medium", "بيمنع تضمين الموقع في iframe (حماية من Clickjacking)."),
    "x-content-type-options": ("X-Content-Type-Options", "low", "بيمنع المتصفح يخمّن نوع الملف (MIME sniffing)."),
    "referrer-policy": ("Referrer-Policy", "low", "بيمنع تسريب روابط داخلية لمواقع تانية."),
    "permissions-policy": ("Permissions-Policy", "info", "بيحدد صلاحيات المتصفح (كاميرا، ميكروفون...)."),
}


SHARED_PLATFORMS = (
    "github.io", "githubusercontent.com", "vercel.app", "netlify.app", "pages.dev",
    "workers.dev", "herokuapp.com", "web.app", "firebaseapp.com", "blogspot.com",
    "wordpress.com", "wixsite.com", "weebly.com", "glitch.me", "onrender.com",
    "azurewebsites.net", "cloudfront.net", "surge.sh", "gitlab.io", "readthedocs.io",
    "webflow.io", "myshopify.com", "carrd.co", "notion.site", "sites.google.com",
)


def shared_platform(host: str) -> str:
    """لو النطاق تابع لمنصة استضافة مشتركة، يرجّع اسم المنصة — يعني DNS مش في إيد صاحبه."""
    h = (host or "").lower()
    for s in SHARED_PLATFORMS:
        if h == s or h.endswith("." + s):
            return s
    return ""


def _mk(fid, title, severity, category, **kw):
    return Finding(id=fid, title=title, severity=severity, category=category, **kw)


async def _get(client, url, **kw):
    try:
        r = await client.get(url, follow_redirects=True, **kw)
        return r
    except Exception as e:
        return None


# ---------------------------------------------------------------- headers
def check_headers(resp, https_url, findings):
    h = {k.lower(): v for k, v in resp.headers.items()}
    missing = []
    for name, (label, sev, why) in SECURITY_HEADERS.items():
        if name not in h:
            missing.append(name)
            findings.append(_mk(
                f"header-{name}", f"هيدر أمان ناقص: {label}", sev, "headers",
                description=f"السيرفر مش بيبعت هيدر {label}.",
                evidence=f"{label}: غير موجود",
                impact=why,
                exploit="المتصفح بيبقى مسموح له يتصرف في الحالات اللي الهيدر كان هيمنعها (تنفيذ سكربت، تضمين، تسريب ريفرر).",
                fix=f"أضف الهيدر {label} على السيرفر/الـCDN. مثال: {name}: " + _header_example(name),
                refs=["https://owasp.org/www-project-secure-headers/"],
            ))
    csp = h.get("content-security-policy", "")
    if csp and "unsafe-inline" in csp:
        findings.append(_mk(
            "header-csp-unsafe-inline", "سياسة CSP ضعيفة (unsafe-inline)", "low", "headers",
            description="الـCSP بيسمح بـinline scripts، وده بيلغي جزء كبير من الحماية ضد XSS.",
            evidence=csp[:300], impact="ثغرة XSS تبقى أسهل في التنفيذ.",
            exploit="لو فيه نقطة إدخال غير آمنة، المهاجم يقدر يحقن <script> وينفّذ كود.",
            fix="شيل 'unsafe-inline' واستخدم nonce أو hash للسكربتات المسموحة.",
            refs=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"],
        ))
    if https_url and "strict-transport-security" in h:
        m = re.search(r"max-age=(\d+)", h["strict-transport-security"])
        if m and int(m.group(1)) < 15552000:
            findings.append(_mk(
                "header-hsts-short", "مدة HSTS قصيرة", "low", "headers",
                description="max-age أقل من 180 يوم.",
                evidence=h["strict-transport-security"], impact="الحماية من الهبوط لـHTTP بتبقى محدودة.",
                exploit="شبكة مشتركة (Wi-Fi عام) تقدر تنزّل الاتصال لـHTTP وتسرق الجلسة.",
                fix="max-age=31536000; includeSubDomains; preload",
            ))
    # بصمة السيرفر
    banner = []
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        if name in h:
            banner.append(f"{name}: {h[name]}")
    if banner:
        findings.append(_mk(
            "server-banner", "السيرفر بيكشف نوعه وإصداره", "low", "server",
            description="رسائل الرد فيها اسم السيرفر/التقنية، وده بيسهّل على المهاجم يستهدف إصدار معروف فيه ثغرات.",
            evidence=" | ".join(banner)[:300], impact="تسريع الاستهداف (fingerprinting).",
            exploit="المهاجم يعرف الإصدار ويجيب ثغراته من NVD ويجرّبها.",
            fix="شيل أو عمّم الهيدرز دي (server_tokens off في nginx، إخفاء X-Powered-By).",
        ))
    # CORS مفتوح
    acao = h.get("access-control-allow-origin", "")
    acac = h.get("access-control-allow-credentials", "")
    if acao == "*" and acac.lower() == "true":
        findings.append(_mk(
            "cors-wildcard-credentials", "CORS مفتوح مع السماح بالكوكيز", "high", "headers",
            description="الموقع بيسمح لأي أصل (Origin) يقرأ ردوده مع بيانات الاعتماد.",
            evidence=f"Access-Control-Allow-Origin: {acao} | Access-Control-Allow-Credentials: {acac}",
            impact="أي موقع خبيث يقدر يقرأ بيانات المستخدم المسجّل.",
            exploit="صفحة خبيثة تعمل fetch(..., {credentials:'include'}) وتقرأ الرد بالكامل.",
            fix="حدّد الأصول المسموحة بالاسم، ومتستخدمش * مع credentials.",
        ))
    return h


def _header_example(name):
    return {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "geolocation=(), camera=(), microphone=()",
    }.get(name, "")


# ---------------------------------------------------------------- cookies
def check_cookies(resp, findings):
    raw = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else [resp.headers.get("set-cookie", "")]
    for c in [x for x in raw if x]:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        problems = []
        if "secure" not in low:
            problems.append("Secure")
        if "httponly" not in low:
            problems.append("HttpOnly")
        if "samesite" not in low:
            problems.append("SameSite")
        if problems:
            sev = "medium" if "Secure" in problems else "low"
            findings.append(_mk(
                f"cookie-{name}", f"كوكي «{name}» ناقصها خصائص حماية", sev, "cookies",
                description="خصائص ناقصة: " + "، ".join(problems),
                evidence=c[:200],
                impact="الكوكي معرّضة للسرقة عبر XSS أو عبر شبكة غير آمنة.",
                exploit="سكربت XSS يقرأ document.cookie، أو اعتراض الشبكة لو Secure ناقص.",
                fix="أضف Secure; HttpOnly; SameSite=Lax (أو Strict) لكل كوكي جلسة.",
                refs=["https://owasp.org/www-community/controls/SecureCookieAttribute"],
            ))


# ---------------------------------------------------------------- TLS
def check_tls(host, findings, port=443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                ver = ss.version()
                cipher = ss.cipher()[0]
    except ssl.SSLCertVerificationError as e:
        findings.append(_mk(
            "tls-invalid-cert", "شهادة TLS غير صالحة أو غير موثوقة", "high", "tls",
            description="المتصفح بيرفض الشهادة دي.",
            evidence=str(e)[:300],
            impact="المستخدمين بيشوفوا تحذير أمان، والاتصال عرضة للاعتراض.",
            exploit="مهاجم في الشبكة يعمل MITM بسهولة لأن الثقة مش متحققة.",
            fix="استخدم شهادة من CA معروف (Let's Encrypt مجاني) وجدّدها تلقائيًا.",
        ))
        cert, ver, cipher = {}, "?", "?"
    except Exception as e:
        findings.append(_mk(
            "tls-error", "تعذّر فحص TLS", "info", "tls",
            description="الاتصال على 443 مش متاح أو فشل.",
            evidence=str(e)[:200], impact="معلومة للسياق فقط.",
            exploit="-", fix="تأكد إن الموقع شغال على HTTPS.",
        ))
        return
    try:
        not_after = datetime.datetime.strptime(cert.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z")
        days = (not_after - datetime.datetime.utcnow()).days
        issuer = dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "?")
        subject = dict(x[0] for x in cert.get("subject", [])).get("commonName", "?")
        if days < 0:
            findings.append(_mk("tls-expired", "شهادة TLS منتهية", "high", "tls",
                                description="الشهادة منتهية بالفعل.", evidence=f"انتهت في {not_after.date()}",
                                impact="الموقع بيبان غير آمن.", exploit="اعتراض الاتصال سهل.",
                                fix="جدّد الشهادة فورًا وفعّل التجديد التلقائي."))
        elif days < 14:
            findings.append(_mk("tls-expiring", "شهادة TLS قربت تنتهي", "medium", "tls",
                                description=f"فاضل {days} يوم على انتهاء الشهادة.",
                                evidence=f"notAfter={not_after.date()}", impact="الموقع هيقف أو يبان غير آمن قريبًا.",
                                exploit="-", fix="جدّد الشهادة وفعّل التجديد التلقائي (certbot renew)."))
        if ver in ("TLSv1", "TLSv1.1"):
            findings.append(_mk("tls-old-version", f"إصدار TLS قديم ({ver})", "high", "tls",
                                description="السيرفر بيقبل إصدار TLS قديم فيه ثغرات معروفة.",
                                evidence=f"{ver} / {cipher}", impact="إمكانية فك التشفير أو الهبوط.",
                                exploit="أدوات مثل testssl/sslyze تفرض الإصدار القديم وتستغل نقاط ضعفه.",
                                fix="اقبل TLS 1.2 و1.3 فقط."))
        if cert:
            findings.append(_mk("tls-info", "معلومات شهادة TLS", "info", "tls",
                                description=f"المُصدر: {issuer} | الاسم: {subject} | ينتهي بعد {days} يوم | {ver}",
                                evidence=f"{ver} / {cipher}", impact="معلومة للسياق.",
                                exploit="-", fix="-"))
    except Exception:
        pass


# ---------------------------------------------------------------- exposed files
async def check_exposed(client, base, findings, progress=None):
    rnd = "raqib-" + secrets.token_hex(8)
    soft = await _get(client, urljoin(base, "/" + rnd))
    soft_len = len(soft.content) if soft is not None else 0
    soft_status = soft.status_code if soft is not None else 404
    for path, sev, title, why in EXPOSED_PATHS:
        r = await _get(client, urljoin(base, path))
        if r is None:
            continue
        if r.status_code == 200 and len(r.content) > 3:
            # تجنّب الإنذارات الكاذبة: لو نفس حجم صفحة 404 التقريبية يبقى مش مكشوف
            if abs(len(r.content) - soft_len) < 24 and soft_status == 200:
                continue
            body = r.text[:600]
            if path.endswith(".git/config") and "[core]" not in body:
                continue
            if path.endswith(".env") and "=" not in body:
                continue
            findings.append(_mk(
                f"exposed{path.replace('/', '-')}", title, sev, "exposure",
                description=f"المسار {path} بيرجع 200 ومحتواه حقيقي.",
                evidence=body[:300],
                impact=why,
                exploit=f"أي حد يفتح {urljoin(base, path)} ويقرأ المحتوى مباشرة، من غير أي تسجيل دخول.",
                fix=f"امنع الوصول للمسار {path} من إعدادات السيرفر، وامسح الملفات الحساسة من مجلد النشر.",
                refs=["https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration"],
            ))
    for d in LISTING_DIRS:
        r = await _get(client, urljoin(base, d))
        listing = r is not None and r.status_code == 200 and (
            re.search(r"<title>[^<]*(index of|directory listing)", r.text[:2000], re.I)
            or "Parent Directory" in r.text[:4000])
        if listing:
            findings.append(_mk(
                f"dirlist{d.replace('/', '-')}", f"سرد مجلدات مفتوح: {d}", "high", "exposure",
                description="المجلد بيعرض قائمة ملفاته لأي زائر.",
                evidence=r.text[:300],
                impact="أي حد يشوف كل الملفات اللي جوه ويحمّلها.",
                exploit=f"افتح {urljoin(base, d)} وشوف الملفات، ونزّل أي حاجة حساسة.",
                fix="اقفل autoindex في nginx (autoindex off) أو Options -Indexes في Apache.",
            ))


# ---------------------------------------------------------------- JS secrets
async def check_js_secrets(client, page_resp, base, findings):
    if page_resp is None:
        return
    html = page_resp.text or ""
    srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I)
    inline = "\n".join(re.findall(r"<script(?![^>]*src)[^>]*>(.*?)</script>", html, re.S | re.I))
    targets = []
    for s in srcs[:MAX_JS]:
        if s.startswith("data:"):
            continue
        targets.append(urljoin(base, s))
    bodies = [("inline", inline)] if inline.strip() else []
    for t in targets:
        r = await _get(client, t)
        if r is not None and r.status_code == 200 and "javascript" in r.headers.get("content-type", "").lower() or (r is not None and t.endswith(".js") and r.status_code == 200):
            bodies.append((t, r.text))
    seen = set()
    for src, body in bodies:
        for pid, pat, label, sev in SECRET_PATTERNS:
            for m in re.finditer(pat, body):
                val = m.group(0)
                if pid == "generic_secret" and any(k in val for k in ("AIza", "sk_live", "AKIA", "ghp_", "xox")):
                    continue
                key = (pid, val[:40])
                if key in seen:
                    continue
                seen.add(key)
                masked = val[:10] + "…" + val[-4:] if len(val) > 18 else val[:6] + "…"
                if pid == "google_api_key":
                    findings.append(_mk(
                        f"secret-{pid}-{len(seen)}", "مفتاح Google/Firebase ظاهر في الواجهة", "info", "secrets",
                        description="مفتاح من نوع AIza (Google/Firebase) في كود الواجهة — ده طبيعي ومتوقع "
                                    "في أي تطبيق Firebase ويبان لكل زائر بالتصميم.",
                        evidence=f"{src} :: {masked}",
                        impact="المفتاح نفسه مش سر. الخطر في قواعد Firestore/RTDB لو مفتوحة، "
                               "أو لو المفتاح مش مقيّد بنطاقك.",
                        fix="قيّد المفتاح على نطاقك (HTTP referrers) وفعّل App Check، واتأكد إن قواعد "
                            "Firestore/RTDB بترفض غير المسجلين.",
                        refs=["https://firebase.google.com/docs/projects/api-keys"]))
                    continue
                findings.append(_mk(
                    f"secret-{pid}-{len(seen)}", f"{label} مكشوف في الجافاسكريبت", sev, "secrets",
                    description="مفتاح/سر مكتوب في كود الواجهة، وأي زائر يقدر يقراه.",
                    evidence=f"{src} :: {masked}",
                    impact="استخدام المفتاح باسم الموقع: فواتير، قراءة بيانات، أو وصول لخدمات داخلية.",
                    exploit="افتح الملف في المتصفح أو View Source وابحث عن المفتاح، وبعدها استخدمه مباشرة في طلبات API.",
                    fix="انقل المفاتيح لسيرفر (متغيرات بيئة) واستخدم مفاتيح مقيدة (restricted keys) للمفاتيح العامة، وبدّل المفتاح الحالي.",
                    refs=["https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure"],
                ))


# ---------------------------------------------------------------- Firebase
async def check_firebase(client, page_resp, findings):
    if page_resp is None:
        return
    html = page_resp.text or ""
    cfg = {}
    for k in ("apiKey", "authDomain", "databaseURL", "projectId", "storageBucket", "messagingSenderId", "appId"):
        m = re.search(k + r'["\']?\s*[:=]\s*["\']([^"\']+)["\']', html)
        if m:
            cfg[k] = m.group(1)
    if not cfg:
        return
    project = cfg.get("projectId", "")
    findings.append(_mk(
        "firebase-config", "إعدادات Firebase ظاهرة في الواجهة", "info", "firebase",
        description="مفاتيح تهيئة Firebase موجودة في كود الصفحة.",
        evidence=json.dumps({k: (v[:10] + "…" if k == "apiKey" else v) for k, v in cfg.items()}, ensure_ascii=False)[:300],
        impact="الـapiKey نفسه مش سر، لكن لو قواعد الأمان ضعيفة تبقى البيانات مكشوفة.",
        exploit="باستخدام المفاتيح دي تقدر تكلّم Firestore/RTDB مباشرة وتجرّب تقرأ بدون تسجيل دخول.",
        fix="اقفل قواعد الأمان (Firestore rules وRTDB rules) وحدّد الـAPI key على الدومين بتاعك من Google Cloud Console.",
        refs=["https://firebase.google.com/docs/rules"],
    ))
    # RTDB
    rtdb = cfg.get("databaseURL", "")
    if rtdb:
        u = rtdb.rstrip("/") + "/.json"
        r = await _get(client, u)
        if r is not None and r.status_code == 200 and r.text.strip() not in ("null", "", "{}"):
            findings.append(_mk(
                "firebase-rtdb-open", "قاعدة بيانات Firebase RTDB مفتوحة للقراءة", "critical", "firebase",
                description="القراءة من Realtime Database شغالة بدون أي مصادقة.",
                evidence=f"GET {u} → 200 ({len(r.text)} بايت)",
                impact="أي حد يقرأ كل بيانات المشروع.",
                exploit=f"افتح {u} في المتصفح، وهتلاقي البيانات JSON كامل.",
                fix="اقفل القواعد: { \"rules\": { \".read\": false, \".write\": false } } وسمح بالوصول للمصادَقين فقط.",
                refs=["https://firebase.google.com/docs/database/security"],
            ))
        elif r is not None and r.status_code in (401, 403):
            findings.append(_mk("firebase-rtdb-locked", "قاعدة RTDB مقفولة", "info", "firebase",
                                description="محاولة قراءة RTDB بدون مصادقة اترفضت (ده الصح).",
                                evidence=f"GET {u} → {r.status_code}", impact="لا شيء.", exploit="-", fix="-"))
    if project:
        u = f"https://firestore.googleapis.com/v1/projects/{project}/databases/(default)/documents"
        r = await _get(client, u)
        if r is not None and r.status_code == 200:
            findings.append(_mk(
                "firebase-firestore-open", "Firestore مفتوح للقراءة بدون مصادقة", "critical", "firebase",
                description="طلبات قراءة Firestore بدون توكن مصادقة بترجع بيانات.",
                evidence=f"GET {u} → 200",
                impact="تسريب كل مجموعات البيانات.",
                exploit=f"نفس الطلب من أي سكربت، وتقرأ المجموعات كلها.",
                fix="اكتب Firestore rules تمنع القراءة العامة.",
                refs=["https://firebase.google.com/docs/firestore/security/get-started"],
            ))
        elif r is not None and r.status_code in (401, 403):
            findings.append(_mk("firebase-firestore-locked", "Firestore مقفول", "info", "firebase",
                                description="محاولة قراءة Firestore بدون مصادقة اترفضت (ده الصح).",
                                evidence=f"GET {u} → {r.status_code}", impact="لا شيء.", exploit="-", fix="-"))


# ---------------------------------------------------------------- DNS / SPF / DMARC
async def _doh(client, name, rtype):
    try:
        r = await client.get("https://cloudflare-dns.com/dns-query",
                             params={"name": name, "type": rtype},
                             headers={"accept": "application/dns-json"}, timeout=10)
        return [a.get("data", "") for a in r.json().get("Answer", [])]
    except Exception:
        return []


async def check_dns(client, domain, findings):
    a = await _doh(client, domain, "A")
    txt = await _doh(client, domain, "TXT")
    mx = await _doh(client, domain, "MX")
    spf = [t.strip('"') for t in txt if "v=spf1" in t]
    dmarc = await _doh(client, "_dmarc." + domain, "TXT")
    dmarc_spf = [t.strip('"') for t in dmarc if "v=DMARC1" in t]
    findings.append(_mk("dns-info", "سجلات DNS الأساسية", "info", "dns",
                        description=f"A: {', '.join(a[:4]) or '—'} | MX: {', '.join(mx[:3]) or '—'}",
                        evidence=f"TXT count={len(txt)}", impact="سياق.", exploit="-", fix="-"))
    if not spf:
        findings.append(_mk("dns-no-spf", "مافيش سجل SPF", "medium", "dns",
                            description="الدومين مش بيحدد مين مسموح له يبعت بريد باسمه.",
                            impact="سهولة انتحال البريد (Phishing) باسم الدومين.",
                            exploit="أي حد يبعت إيميل From: name@domain ويعدّي فحص SPF عند المستقبل.",
                            fix="أضف TXT: v=spf1 include:_spf.<مزودك> ~all",
                            refs=["https://www.rfc-editor.org/rfc/rfc7208"]))
    else:
        s = spf[0]
        if "+all" in s:
            findings.append(_mk("dns-spf-permissive", "سجل SPF بيسمح للجميع (+all)", "high", "dns",
                                description="السجل بيقول إن أي سيرفر في العالم مسموح له يبعت بريد باسم الدومين.",
                                evidence=s[:200], impact="انتحال بريد مضمون.",
                                exploit="أي سيرفر يبعت بريد باسم الدومين ويمرّ SPF.",
                                fix="غيّر +all إلى ~all أو -all وحدّد المسموح."))
        elif s.strip().endswith("~all"):
            findings.append(_mk("dns-spf-softfail", "سجل SPF ضعيف (~all)", "low", "dns",
                                description="~all بيعتبر البريد الغريب «مشكوك فيه» بس مش مرفوض.",
                                evidence=s[:200], impact="انتحال البريد ممكن يعدّي في بعض الأنظمة.",
                                exploit="إرسال بريد من سيرفر غير مصرّح وتجاوز فلترة بعض المزودين.",
                                fix="استخدم -all بعد ما تتأكد إن كل المرسلين الشرعيين مسجلين."))
    if not dmarc_spf:
        findings.append(_mk("dns-no-dmarc", "مافيش سجل DMARC", "medium", "dns",
                            description="مفيش سياسة DMARC على _dmarc." + domain,
                            impact="مفيش تعليمات للمستقبل يرفض البريد المنتحل.",
                            exploit="انتحال بريد باسم الدومين والوصول لصندوق الضحية.",
                            fix="أضف TXT على _dmarc: v=DMARC1; p=quarantine; rua=mailto:dmarc@domain",
                            refs=["https://dmarc.org/overview/"]))
    elif "p=none" in dmarc_spf[0]:
        findings.append(_mk("dns-dmarc-none", "DMARC في وضع المراقبة فقط (p=none)", "low", "dns",
                            description="السياسة بتسجّل بس ومش بترفض البريد المنتحل.",
                            evidence=dmarc_spf[0][:200], impact="الانتحال لسه ممكن.",
                            exploit="إرسال بريد منتحل وهيوصل للضحية.",
                            fix="انقل لـp=quarantine وبعدها p=reject."))


# ---------------------------------------------------------------- main
async def run_passive(domain: str, url: str, progress=None, allow_probing: bool = False):
    findings = []
    parsed = urlparse(url)
    https_url = url if parsed.scheme == "https" else "https://" + parsed.netloc + parsed.path
    http_url = "http://" + parsed.netloc + parsed.path
    headers_out = {}
    recon_out = {}
    async with httpx.AsyncClient(timeout=TIMEOUT, headers={"User-Agent": UA}, verify=True) as client:
        resp = await _get(client, https_url)
        if resp is None:
            resp = await _get(client, http_url)
            if resp is not None:
                findings.append(_mk("no-https", "الموقع مش بيفتح على HTTPS", "high", "tls",
                                    description="الاتصال المشفّر فشل، والموقع رد على HTTP.",
                                    impact="كل البيانات (وكوكيز الجلسة) بتمشي مكشوفة.",
                                    exploit="اعتراض الشبكة يقرأ كلمات السر والجلسات.",
                                    fix="فعّل HTTPS بشهادة مجانية واعمل تحويل دائم من HTTP."))
        if resp is None:
            return {"ok": False, "error": "تعذّر الوصول للموقع", "findings": []}
        final_url = str(resp.url)
        base = f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}"
        headers_out = {k.lower(): v for k, v in resp.headers.items()}
        if progress: await progress("الهيدرز والكوكيز")
        check_headers(resp, https_url if parsed.scheme == "https" else None, findings)
        check_cookies(resp, findings)
        if progress: await progress("تفكيك سياسات CSP وHSTS وReferrer")
        from . import policy as _pol
        _pol.check_csp(headers_out.get("content-security-policy", ""), findings)
        _pol.check_headers_deep(headers_out, https_url, findings)
        _pol.check_cookies_deep(resp, https_url, findings)
        if progress: await progress("تحقق CORS بهيدر Origin واحد")
        try:
            await _pol.check_cors(client, final_url, findings)
        except Exception:
            pass
        if progress: await progress("تفاصيل الشهادة وقبول الإصدارات القديمة")
        try:
            await asyncio.to_thread(_pol.check_tls_deep, parsed.hostname, findings)
        except Exception:
            pass
        if progress: await progress("شهادة TLS")
        await asyncio.to_thread(check_tls, parsed.hostname, findings)
        if allow_probing:
            if progress: await progress("الملفات المكشوفة (بعد إثبات الملكية)")
            await check_exposed(client, base, findings)
        if progress: await progress("أسرار الجافاسكريبت")
        await check_js_secrets(client, resp, base, findings)
        if allow_probing:
            if progress: await progress("إعدادات Firebase (بعد إثبات الملكية)")
            await check_firebase(client, resp, findings)
        if progress: await progress("DNS وSPF وDMARC")
        await check_dns(client, parsed.hostname, findings)
        if progress: await progress("استطلاع سلبي أعمق (بريد، نطاقات فرعية، تقنيات)")
        try:
            from . import recon as _recon
            js_urls = [urljoin(base, u) for u in
                       re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', resp.text or "", re.I)[:12]]
            recon_out = await _recon.run(client, parsed.hostname, base, resp, js_urls, findings, progress=progress)
        except Exception:
            recon_out = {}
        if progress: await progress("الإضافات")
        await run_plugins(Ctx(client, base, parsed.hostname, final_url, resp, findings), progress=progress)
        if progress: await progress("الزحف على الصفحات وتحليل الجافاسكريبت")
        try:
            from . import crawl as _crawl
            await _crawl.run_crawl(client, base, final_url, resp.text, findings,
                                   allow_probing=allow_probing, progress=progress)
        except Exception:
            pass
        # تحويل HTTP → HTTPS
        try:
            r = await client.get(http_url, follow_redirects=False)
            loc = r.headers.get("location", "")
            if r.status_code < 300 or (r.status_code in (301, 302, 307, 308) and not loc.startswith("https")):
                findings.append(_mk("no-https-redirect", "مافيش تحويل دائم من HTTP إلى HTTPS", "medium", "tls",
                                    description="النسخة غير المشفّرة مش بتحوّل الزائر تلقائيًا لـHTTPS.",
                                    evidence=f"HTTP {r.status_code} → {loc or 'بدون تحويل'}",
                                    impact="الزيارة الأولى تبقى قابلة للاعتراض.",
                                    exploit="حقن في أول طلب HTTP قبل التحويل (SSL stripping).",
                                    fix="أضف redirect 301 من 80 إلى 443، مع HSTS."))
        except Exception:
            pass
    meta = {
        "final_url": final_url,
        "status": resp.status_code,
        "server": headers_out.get("server", "—"),
        "powered_by": headers_out.get("x-powered-by", "—"),
        "content_type": headers_out.get("content-type", "—"),
        "headers": headers_out,
    }
    return {"ok": True, "meta": meta, "findings": findings, "probed": allow_probing,
            "recon": recon_out}
