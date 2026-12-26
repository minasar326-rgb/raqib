"""الزحف وتحليل الصفحات — الطبقة اللي بتخلي الفحص مش سطحي.

بيزحف على روابط نفس الموقع (من الصفحة الرئيسية + sitemap.xml)، وبيحلل كل صفحة:
هيدرز وكوكيز لكل صفحة، محتوى مختلط، سكربتات بدون SRI، روابط بتفتح نافذة جديدة
بدون noopener، أكواد eval، فورمز (GET بكلمة سر، بدون حماية CSRF، إرسال على HTTP)،
تعليقات فيها أسرار، إيميلات مكشوفة، وsource maps مكشوفة.

وبعد كده بيحمّل ملفات الجافاسكريبت نفسها (نفس النطاق فقط) ويدوّر جواها على:
مفاتيح وأسرار، نقاط API داخلية، وsource maps. والمكتبات المستخدمة بتتفحص في OSV.

كل ده قراءة عامة لصفحات وملفات الموقع نفسه — مفيش أي محاولة استغلال.
"""
import re
from urllib.parse import urljoin, urlparse, urldefrag

from .models import Finding

MAX_PAGES_FREE = 6
MAX_PAGES_OWNED = 25
MAX_JS = 12
MAX_JS_BYTES = 400_000

HREF_RE = re.compile(r'<a[^>]+href=["\']([^"\'#]+)["\']', re.I)
SCRIPT_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
FORM_OPEN_RE = re.compile(r"<form\b([^>]*)>", re.I)
INPUT_RE = re.compile(r"<input\b([^>]*)>", re.I)
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
MAP_RE = re.compile(r"sourceMappingURL=([^\s*\"']+)")
ENDPOINT_RE = re.compile(r"""["'`](/?(?:api|v\d|graphql|rest)/[A-Za-z0-9_\-./{}$:]{2,80})["'`]""")
ATTR_RE = re.compile(r'(\w[\w-]*)\s*=\s*"([^"]*)"|(\w[\w-]*)\s*=\s*\'([^\']*)\'')
SENSITIVE_COMMENT = ("todo", "fixme", "hack", "password", "passwd", "secret", "api key", "apikey",
                     "token", "internal", "admin", "backdoor", "debug", "test user", "db_", "mysql",
                     "staging", "private")
TECH_HINTS = [
    (r"wp-content|wp-includes", "WordPress"),
    (r"/_next/", "Next.js"),
    (r"__NEXT_DATA__", "Next.js"),
    (r"ng-version|angular", "Angular"),
    (r"data-reactroot|react", "React"),
    (r"vue(\.min)?\.js|__VUE__", "Vue"),
    (r"django|csrfmiddlewaretoken", "Django"),
    (r"laravel_session|XSRF-TOKEN", "Laravel"),
    (r"ASP.NET|__VIEWSTATE", "ASP.NET"),
    (r"shopify", "Shopify"),
    (r"firebase", "Firebase"),
]


def _mk(fid, title, severity, category, **kw):
    return Finding(id=fid, title=title, severity=severity, category=category, **kw)


def _attrs(blob):
    out = {}
    for m in ATTR_RE.finditer(blob or ""):
        k = (m.group(1) or m.group(3) or "").lower()
        v = m.group(2) if m.group(2) is not None else m.group(4)
        if k:
            out[k] = v or ""
    return out


def _same_origin(url, base):
    try:
        a, b = urlparse(url), urlparse(base)
        return a.netloc == b.netloc and a.scheme in ("http", "https")
    except Exception:
        return False


async def _discover(client, base, start_url, start_html, max_pages):
    """روابط نفس الموقع من الصفحة الرئيسية + sitemap.xml."""
    seen, queue = [], []
    for href in HREF_RE.findall(start_html or ""):
        u = urldefrag(urljoin(start_url, href))[0]
        if _same_origin(u, base) and u not in queue:
            queue.append(u)
    try:
        r = await client.get(urljoin(base, "/sitemap.xml"))
        if r.status_code == 200 and "<urlset" in r.text[:2000]:
            for loc in re.findall(r"<loc>([^<]+)</loc>", r.text)[:60]:
                u = loc.strip()
                if _same_origin(u, base) and u not in queue:
                    queue.append(u)
    except Exception:
        pass
    pages = [(start_url, start_html)]
    for u in queue:
        if len(pages) >= max_pages:
            break
        try:
            r = await client.get(u, follow_redirects=True)
            if r.status_code == 200 and "html" in (r.headers.get("content-type", "") or "html"):
                pages.append((str(r.url), r.text))
        except Exception:
            continue
    return pages


async def run_crawl(client, base, start_url, start_html, findings, allow_probing=False, progress=None):
    max_pages = MAX_PAGES_OWNED if allow_probing else MAX_PAGES_FREE
    pages = await _discover(client, base, start_url, start_html, max_pages)

    home_headers = set()
    try:
        r0 = await client.get(start_url)
        home_headers = {k.lower() for k in r0.headers}
    except Exception:
        pass

    agg = {}

    def note(key, url, detail=""):
        agg.setdefault(key, {"urls": [], "detail": detail})
        if url and url not in agg[key]["urls"] and len(agg[key]["urls"]) < 5:
            agg[key]["urls"].append(url)

    js_urls, forms_total = set(), 0
    for purl, html in pages:
        low = (html or "")
        # محتوى مختلط
        for m in re.findall(r'(?:src|href)=["\'](http://[^"\']+)["\']', low, re.I):
            if urlparse(start_url).scheme == "https":
                note("page-mixed-content", purl, m[:80])
                break
        # سكربتات خارجية بدون SRI
        for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\'][^>]*>', low, re.I):
            tag, src = m.group(0), m.group(1)
            if src.startswith("http") and not _same_origin(src, base) and "integrity=" not in tag.lower():
                note("page-sri-missing", purl, src[:90])
            if _same_origin(urljoin(purl, src), base):
                js_urls.add(urljoin(purl, src))
        # noopener
        if re.search(r'target=["\']_blank["\']', low, re.I) and not re.search(r'rel=["\'][^"\']*noopener', low, re.I):
            note("page-noopener", purl)
        # eval / document.write
        if re.search(r"\beval\s*\(", low) or re.search(r"new\s+Function\s*\(", low):
            note("page-eval", purl)
        # تعليقات فيها كلمات حساسة
        for c in COMMENT_RE.findall(low):
            cl = c.lower()
            if any(w in cl for w in SENSITIVE_COMMENT) and len(c.strip()) > 8:
                note("page-comment-leak", purl, re.sub(r"\s+", " ", c.strip())[:110])
                break
        # إيميلات
        for e in EMAIL_RE.findall(re.sub(r"<[^>]+>", " ", low)):
            if not e.lower().endswith((".png", ".jpg", ".gif", ".webp")):
                note("page-email-exposed", purl, e[:80])
                break
        # فورمز
        for fm in FORM_RE.finditer(low):
            forms_total += 1
            open_tag = FORM_OPEN_RE.search(fm.group(0))
            at = _attrs(open_tag.group(1) if open_tag else "")
            action, method = at.get("action", ""), at.get("method", "get").lower()
            body = fm.group(1)
            has_pw = bool(re.search(r'type=["\']password["\']', body, re.I))
            if has_pw and method == "get":
                note("page-form-get-password", purl, f"{action or '(نفس الصفحة)'}")
            if method == "post":
                if not re.search(r'name=["\'][^"\']*(csrf|token|nonce)[^"\']*["\']', body, re.I):
                    note("page-form-no-csrf", purl, action or "(نفس الصفحة)")
            if action.startswith("http://"):
                note("page-form-insecure", purl, action[:80])
        # source map في HTML
        for m in MAP_RE.findall(low):
            note("page-sourcemap-exposed", purl, m[:100])

    # الهيدرز: صفحة فرعية ناقصها هيدر موجود في الرئيسية
    for purl, _h in pages[1:6]:
        try:
            r = await client.get(purl)
            hh = {k.lower() for k in r.headers}
            missing = home_headers - hh
            for m in ("content-security-policy", "x-frame-options", "x-content-type-options",
                      "strict-transport-security", "referrer-policy"):
                if m in missing:
                    note("page-header-inconsistent", purl, m)
                    break
        except Exception:
            continue

    # الجافاسكريبت: أسرار ونقاط API وsource maps
    endpoints = set()
    scanned_js = 0
    for u in list(js_urls)[:MAX_JS]:
        try:
            r = await client.get(u)
            if r.status_code != 200 or len(r.content) > MAX_JS_BYTES:
                continue
            scanned_js += 1
            body = r.text
            from . import passive as _p
            for pid, pat, label, sev in _p.SECRET_PATTERNS:
                if not re.search(pat, body):
                    continue
                if pid == "google_api_key":
                    note("js-google-key", u, "مفتاح Google/Firebase")
                elif pid == "generic_secret":
                    continue   # نفس المفتاح بيتكرر في نمط عام
                else:
                    note("js-secret", u, label)
            for ep in ENDPOINT_RE.findall(body)[:40]:
                if len(endpoints) < 25:
                    endpoints.add(ep)
            for m in MAP_RE.findall(body):
                note("page-sourcemap-exposed", u, m[:100])
        except Exception:
            continue

    # المكتبات عبر كل الصفحات → OSV
    try:
        from .plugins import sbom as _sbom
        libs = _sbom._detect(list(js_urls)) if js_urls else {}
        if libs:
            findings.append(_mk("sbom-inventory", "جرد المكتبات (SBOM)", "info", "dependencies",
                                description="المكتبات المكتشفة من كل صفحات الموقع: " +
                                            ", ".join(f"{k}@{v}" for k, v in libs.items()),
                                evidence=" | ".join(list(js_urls)[:8]),
                                impact="سياق لتحديد الثغرات المعروفة في المكونات.",
                                fix="حدّث المكتبات بانتظام وثبّت الإصدارات."))
            for pkg, ver in libs.items():
                for v in (await _sbom._osv(client, pkg, ver))[:2]:
                    cve = next((a for a in (v.get("aliases") or []) if a.startswith("CVE-")), None)
                    findings.append(_mk("dep-" + v.get("id", pkg), f"ثغرة معروفة في {pkg} {ver}",
                                        _sbom._sev(v), "dependencies",
                                        description=(v.get("summary") or "")[:400],
                                        evidence=f"{pkg}@{ver} :: {v.get('id')}",
                                        impact="استغلال الثغرة ممكن من المتصفح مباشرة.",
                                        fix=f"حدّث {pkg} لآخر إصدار آمن.",
                                        refs=[x.get("url") for x in (v.get("references") or [])[:2] if x.get("url")],
                                        cve=cve))
    except Exception:
        pass

    def urls(key):
        return " · ".join(agg[key]["urls"][:4])

    def detail(key):
        return agg[key]["detail"]

    if "page-mixed-content" in agg:
        findings.append(_mk("page-mixed-content", "محتوى غير مشفّر داخل صفحة HTTPS", "medium", "page",
                            description="الصفحة بتحمّل ملفات عبر HTTP جوه صفحة مشفّرة.",
                            evidence=urls("page-mixed-content") + " — مثال: " + detail("page-mixed-content"),
                            impact="الملف قابل للاعتراض والتعديل، وده بيكسر تشفير الصفحة.",
                            fix="خلّي كل الروابط https:// أو // بدون بروتوكول، وفعّل CSP بترقية تلقائية.",
                            refs=["https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"]))
    if "page-sri-missing" in agg:
        findings.append(_mk("page-sri-missing", "سكربتات خارجية بدون تحقق تكامل (SRI)", "low", "page",
                            description="ملفات جافاسكريبت من نطاقات خارجية من غير بصمة integrity، "
                                        "فلو النطاق اتاخترق يتنفّذ كود مش بتاعك.",
                            evidence=urls("page-sri-missing") + " — مثال: " + detail("page-sri-missing"),
                            impact="تنفيذ كود من مصدر خارجي في صفحتك (Supply chain).",
                            fix="أضف integrity=\"sha384-...\" crossorigin=\"anonymous\" لكل سكربت خارجي، "
                                "أو استضف الملفات عندك.",
                            refs=["https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"]))
    if "page-noopener" in agg:
        findings.append(_mk("page-noopener", "روابط بتفتح نافذة جديدة بدون noopener", "low", "page",
                            description="الروابط بـtarget=_blank من غير rel=noopener بتسمح للصفحة الجديدة "
                                        "بالتحكم في صفحتك (Tabnabbing).",
                            evidence=urls("page-noopener"),
                            impact="الصفحة المفتوحة تقدر تغيّر صفحتك لنموذج تسجيل دخول مزيّف.",
                            fix="أضف rel=\"noopener noreferrer\" لكل رابط target=_blank."))
    if "page-eval" in agg:
        findings.append(_mk("page-eval", "استخدام eval أو new Function", "low", "page",
                            description="تنفيذ كود من نص وقت التشغيل بيفتح باب لتنفيذ سكربت لو حصل حقن.",
                            evidence=urls("page-eval"),
                            impact="بيحوّل أي XSS بسيط لتنفيذ كود كامل.",
                            fix="استبدل eval بـJSON.parse أو منطق مباشر، وفعّل CSP بدون unsafe-eval."))
    if "page-comment-leak" in agg:
        findings.append(_mk("page-comment-leak", "تعليقات في الكود بتكشف تفاصيل داخلية", "low", "page",
                            description="تعليقات HTML فيها كلمات زي password/token/internal/مسار إداري.",
                            evidence=urls("page-comment-leak") + " — " + detail("page-comment-leak"),
                            impact="معلومات بتساعد المهاجم يحدد نقاط الدخول.",
                            fix="شيل التعليقات من نسخة الإنتاج (minify + strip comments)."))
    if "page-email-exposed" in agg:
        findings.append(_mk("page-email-exposed", "إيميلات مكشوفة في الصفحة", "info", "page",
                            description="إيميلات ظاهرة في كود الصفحة بتتجمّع للتصيّد والبريد المزعج.",
                            evidence=urls("page-email-exposed") + " — " + detail("page-email-exposed"),
                            impact="هدف جاهز للتصيّد وهندسة اجتماعية.",
                            fix="استبدلها بنموذج تواصل، أو استخدم عنوان عام زي contact@ وصورة بدل النص."))
    if "page-form-get-password" in agg:
        findings.append(_mk("page-form-get-password", "فورم كلمة سر بيتبعت بـGET", "high", "page",
                            description="حقل كلمة سر في فورم method=GET، فالقيمة بتتحط في الرابط.",
                            evidence=urls("page-form-get-password") + " — " + detail("page-form-get-password"),
                            impact="كلمة السر تتسجّل في سجلات السيرفر والتاريخ والـReferrer.",
                            fix="خلّي method=\"post\" وخلّي الفورم على HTTPS، وامنع تخزين الردود."))
    if "page-form-no-csrf" in agg:
        findings.append(_mk("page-form-no-csrf", "فورم POST بدون حماية CSRF", "medium", "page",
                            description="مفيش حقل token/csrf جوه الفورم، يعني ممكن موقع تاني يرسل الفورم "
                                        "باسم المستخدم من غير علمه.",
                            evidence=urls("page-form-no-csrf") + " — " + detail("page-form-no-csrf"),
                            impact="تنفيذ عمليات باسم المستخدم (تغيير بيانات/تحويل) من صفحة خارجية.",
                            fix="أضف توكن CSRF لكل فورم POST وتحقّق منه على السيرفر (SameSite=Lax كمان)."))
    if "page-form-insecure" in agg:
        findings.append(_mk("page-form-insecure", "فورم بيرسل البيانات على HTTP", "high", "page",
                            description="action الفورم بيبدأ بـhttp:// فبيانات الفورم بتمشي مكشوفة.",
                            evidence=urls("page-form-insecure") + " — " + detail("page-form-insecure"),
                            impact="اعتراض البيانات أثناء الإرسال.",
                            fix="غيّر action لـhttps:// وفعّل HSTS."))
    if "page-sourcemap-exposed" in agg:
        findings.append(_mk("page-sourcemap-exposed", "ملفات source map مكشوفة", "medium", "page",
                            description="الصفحة بتشاور على خرايط سورس (.map) بتكشف الكود المصدري الأصلي "
                                        "بأسماء الملفات والتعليقات.",
                            evidence=urls("page-sourcemap-exposed") + " — " + detail("page-sourcemap-exposed"),
                            impact="تسريب الكود المصدري ومسارات داخلية وأسماء متغيرات بتسهّل الاستغلال.",
                            fix="شيل sourceMappingURL من نسخة الإنتاج أو احمي ملفات .map."))
    if "js-google-key" in agg and not any(f.id.startswith("secret-google_api_key") for f in findings):
        findings.append(_mk("js-google-key", "مفتاح Google/Firebase ظاهر في الواجهة", "info", "secrets",
                            description="مفتاح من نوع AIza (Google/Firebase) موجود في ملف الجافاسكريبت. "
                                        "ده طبيعي ومتوقع في أي تطبيق Firebase ويبان لكل زائر بالتصميم.",
                            evidence=urls("js-google-key"),
                            impact="المفتاح نفسه مش سر. الخطر الحقيقي في قواعد Firestore/RTDB لو مفتوحة، "
                                   "أو لو المفتاح مش مقيّد بنطاقك.",
                            fix="قيّد المفتاح في Google Cloud Console على نطاقك (HTTP referrers) وفعّل "
                                "App Check، واتأكد إن قواعد Firestore/RTDB بترفض القراءة والكتابة "
                                "لغير المسجلين. لو قواعدك مفتوحة، الفحص المعمّق بعد إثبات الملكية "
                                "هيكشفها.",
                            refs=["https://firebase.google.com/docs/projects/api-keys"]))
    if "js-secret" in agg:
        findings.append(_mk("js-secret-in-bundle", "أسرار مكتوبة داخل ملفات الجافاسكريبت", "high", "secrets",
                            description="لقينا نمط مفتاح/سر جوه ملف جافاسكريبت محمّل من الموقع: "
                                        + detail("js-secret"),
                            evidence=urls("js-secret"),
                            impact="أي زائر يقدر يقرأ المفتاح ويستخدمه على حسابك.",
                            fix="انقل المفاتيح لسيرفر (متغيرات بيئة)، وبدّل المفتاح ده فورًا، وقصر صلاحياته."))
    if "page-header-inconsistent" in agg:
        findings.append(_mk("page-header-inconsistent", "هيدرز الأمان مش موجودة على كل الصفحات", "low", "page",
                            description="صفحات فرعية ناقصها هيدرز موجودة على الصفحة الرئيسية.",
                            evidence=urls("page-header-inconsistent") + " — " + detail("page-header-inconsistent"),
                            impact="الحماية بتتطبق على صفحة وتسيب غيرها.",
                            fix="طبّق الهيدرز على مستوى السيرفر/الـCDN لكل المسارات مش الصفحة الرئيسية بس."))
    if endpoints:
        findings.append(_mk("page-js-endpoints", "نقاط API داخلية مكشوفة في الجافاسكريبت", "info", "page",
                            description="مسارات API ظاهرة في كود الواجهة (مفيدة لمراجعة الصلاحيات).",
                            evidence=" · ".join(sorted(endpoints)[:12]),
                            impact="خريطة نقاط الدخول — راجع كل واحدة إنها بتتحقق من الصلاحيات.",
                            fix="مفيش حل مطلوب بحد ذاته؛ اتأكد إن كل نقطة بتتحقق من المستخدم والملكية."))

    tech = set()
    joined = " ".join(h or "" for _u, h in pages).lower()
    for pat, name in TECH_HINTS:
        if re.search(pat, joined, re.I):
            tech.add(name)
    return {"pages": len(pages), "js": scanned_js, "forms": forms_total}
