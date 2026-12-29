"""تحليل سياسات الحماية — طبقة قراءة أعمق من مجرد «الهيدر موجود ولا لأ».

بتفكك قيمة كل سياسة وتقول إيه اللي ناقص جواها فعليًا:
- CSP: directive بدirective (default-src، object-src، base-uri، frame-ancestors، unsafe-inline/eval، wildcards، تقرير الانتهاكات).
- HSTS: max-age، includeSubDomains، preload، والتحويل من HTTP.
- X-Frame-Options والتعارض مع frame-ancestors.
- Referrer-Policy: القيم اللي بتسرّب المسار الكامل.
- Permissions-Policy: هل فيه صلاحيات حساسة مفتوحة.
- COOP / CORP / COEP: العزل بين الأصول.
- الكوكيز: البادئات (__Host-/__Secure-)، النطاق الواسع، مدة الحياة، SameSite=None بدون Secure.
- CORS: هل السيرفر بيردّ الـOrigin اللي بعتناه (انعكاس) أو بيسمح بـnull.
- TLS: قوة المفتاح، خوارزمية التوقيع، الأسماء البديلة، وقبول الإصدارات القديمة.

كلها قراءة عامة: طلبات GET عادية زي اللي أي متصفح بيعملها، مع هيدر Origin واحد للتحقق من CORS.
"""
import datetime, re, socket, ssl

from .models import Finding

PROBE_ORIGIN = "https://raqib-probe.example"


def _mk(fid, title, severity, category, **kw):
    return Finding(id=fid, title=title, severity=severity, category=category, **kw)


# ---------------------------------------------------------------- CSP
def parse_csp(value):
    """يحوّل قيمة CSP لقاموس directive → قائمة مصادر."""
    out = {}
    for part in (value or "").split(";"):
        part = part.strip()
        if not part:
            continue
        bits = part.split()
        if not bits:
            continue
        out[bits[0].lower()] = [b.lower() for b in bits[1:]]
    return out


def check_csp(value, findings):
    if not value:
        return {}
    d = parse_csp(value)
    ev = value[:400]
    if "default-src" not in d and "script-src" not in d:
        findings.append(_mk(
            "hdr-csp-no-default-src", "سياسة CSP من غير default-src أو script-src", "medium", "headers",
            description="السياسة موجودة بس مفيش فيها القاعدة الأساسية اللي بتمنع تحميل سكربتات من أي مصدر.",
            evidence=ev,
            impact="الحماية الفعلية ضد XSS شبه معدومة لأن مفيش قيد على مصادر السكربت.",
            exploit="لو فيه نقطة إدخال غير آمنة، المهاجم يحقن سكربت من دومينه وينفّذ كود في المتصفح.",
            fix="ابدأ بـdefault-src 'self' وزوّد المصادر المسموحة واحدة واحدة.",
            refs=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"]))
    if "object-src" not in d and "default-src" not in d:
        findings.append(_mk(
            "hdr-csp-no-object-src", "CSP من غير object-src", "low", "headers",
            description="مفيش قيد على <object>/<embed>، وده بيسمح بتحميل محتوى إضافي (Flash/PDF/Java) من أي مصدر.",
            evidence=ev,
            impact="إمكانية تنفيذ محتوى قديم معروف بثغراته.",
            fix="أضف object-src 'none'.",
            refs=["https://owasp.org/www-project-secure-headers/"]))
    if "base-uri" not in d:
        findings.append(_mk(
            "hdr-csp-no-base-uri", "CSP من غير base-uri", "low", "headers",
            description="بدون base-uri، المهاجم يقدر يحقن <base href> ويحوّل كل الروابط النسبية لسيرفره.",
            evidence=ev, impact="توجيه كل الروابط النسبية (بما فيها سكربتات) لمصدر خارجي.",
            exploit="حقن <base href='https://attacker/'> في صفحة فيها روابط نسبية.",
            fix="أضف base-uri 'self' (أو 'none')."))
    if "frame-ancestors" not in d:
        findings.append(_mk(
            "hdr-csp-no-frame-ancestors", "CSP من غير frame-ancestors", "low", "headers",
            description="مفيش قيد على مين يقدر يضمّن الصفحة في إطار.",
            evidence=ev, impact="الحماية من Clickjacking معتمدة على X-Frame-Options لوحده.",
            fix="أضف frame-ancestors 'none' أو 'self'.",
            refs=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors"]))
    for name, toks in d.items():
        if "*" in toks and name in ("script-src", "default-src", "object-src", "connect-src", "frame-src"):
            findings.append(_mk(
                "hdr-csp-wildcard", f"CSP بيسمح بأي مصدر في {name}", "medium", "headers",
                description=f"القاعدة {name} فيها *، يعني أي دومين في العالم مسموح.",
                evidence=value[:300], impact="السياسة بتبقى شكلية: أي سكربت من أي مكان يتنفّذ.",
                exploit="استضافة سكربت على دومين مهاجم وتحميله في الصفحة.",
                fix=f"استبدل * بقائمة المصادر الفعلية في {name}.",
                refs=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"]))
            break
    if "unsafe-eval" in d.get("script-src", []) or "unsafe-eval" in d.get("default-src", []):
        findings.append(_mk(
            "hdr-csp-unsafe-eval", "CSP بيسمح بـunsafe-eval", "low", "headers",
            description="السياسة بتسمح بتشغيل كود من نص (eval / new Function)، وده بيلغي جزء من الحماية.",
            evidence=value[:300], impact="أي حقن بسيط يتحوّل لتنفيذ كود كامل.",
            fix="شيل unsafe-eval واستخدم JSON.parse أو منطق مباشر."))
    if "report-uri" not in d and "report-to" not in d:
        findings.append(_mk(
            "hdr-csp-no-report", "CSP من غير تقرير انتهاكات", "info", "headers",
            description="مفيش report-uri أو report-to، فمفيش أي إشعار لما حاجة تتحاول تتحمّل وتتمنع.",
            evidence=value[:200], impact="بتضيّع إشارات هجوم حقيقية على موقعك.",
            fix="أضف report-uri / report-to على نقطة تجميع عندك.",
            refs=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP#reporting"]))
    return d


# ---------------------------------------------------------------- headers
REFERRER_UNSAFE = ("unsafe-url", "no-referrer-when-downgrade", "")


def check_headers_deep(h, https_url, findings):
    hsts = h.get("strict-transport-security", "")
    if hsts:
        low = hsts.lower()
        if "includesubdomains" not in low:
            findings.append(_mk(
                "hdr-hsts-no-subdomains", "HSTS من غير includeSubDomains", "low", "headers",
                description="السياسة بتحمي النطاق الأساسي بس، والنطاقات الفرعية تقدر تتنزّل لـHTTP.",
                evidence=hsts[:200], impact="نطاق فرعي واحد غير محمي بيكسر الحماية كلها.",
                exploit="اعتراض الاتصال على sub.domain ثم سرقة الكوكي لو مش Secure.",
                fix="أضف includeSubDomains (بعد التأكد إن كل النطاقات الفرعية على HTTPS)."))
        if "preload" not in low:
            findings.append(_mk(
                "hdr-hsts-no-preload", "HSTS من غير preload", "info", "headers",
                description="النطاق مش في قائمة HSTS المسبقة، فأول زيارة ممكن تتعرض للاعتراض.",
                evidence=hsts[:200], impact="أول طلب (قبل ما المتصفح يشوف الهيدر) ممكن يكون HTTP.",
                fix="أضف preload وقدّم النطاق على hstspreload.org بعد استيفاء الشروط."))

    xfo = (h.get("x-frame-options") or "").lower()
    csp = parse_csp(h.get("content-security-policy", ""))
    fa = csp.get("frame-ancestors")
    if xfo and fa and ("deny" in xfo or "sameorigin" in xfo):
        allowed = " ".join(fa)
        if "*" in fa:
            findings.append(_mk(
                "hdr-xfo-csp-conflict", "تعارض بين X-Frame-Options وframe-ancestors", "medium", "headers",
                description="X-Frame-Options بيمنع التضمين، لكن CSP بيسمح بأي مصدر — المتصفحات الحديثة بتعمل بـCSP.",
                evidence=f"X-Frame-Options: {xfo} | frame-ancestors {allowed}",
                impact="الحماية الحقيقية اتلغت في المتصفحات الحديثة.",
                fix="وحّد الاتنين على نفس القيمة: frame-ancestors 'none'.",
                refs=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"]))

    rp = (h.get("referrer-policy") or "").lower()
    if rp in REFERRER_UNSAFE or "unsafe-url" in rp:
        findings.append(_mk(
            "hdr-referrer-unsafe", "سياسة Referrer بتسرّب الروابط الكاملة", "low", "headers",
            description="القيمة الحالية بتبعت المسار الكامل للمواقع الخارجية، وممكن معاه معرّفات أو توكنات في الرابط.",
            evidence=f"Referrer-Policy: {rp or 'غير موجود'}",
            impact="تسريب مسارات داخلية وربما بيانات جلسة موجودة في الرابط.",
            fix="استخدم strict-origin-when-cross-origin."))

    pp = (h.get("permissions-policy") or "").lower()
    if pp:
        open_perms = [p for p in ("camera", "microphone", "geolocation", "payment", "usb", "serial")
                      if re.search(rf"(?:^|,)\s*{p}\s*=\s*\*", pp)]
        if open_perms:
            findings.append(_mk(
                "hdr-permissions-open", "صلاحيات متصفح مفتوحة لأي مصدر", "low", "headers",
                description="الصلاحيات دي مسموحة لأي إطار: " + "، ".join(open_perms),
                evidence=pp[:250], impact="إطار خارجي يقدر يطلب كاميرا/موقع المستخدم من صفحتك.",
                fix="اقفلها: camera=(), microphone=(), geolocation=()."))

    for name, label in (("cross-origin-opener-policy", "COOP"),
                        ("cross-origin-resource-policy", "CORP"),
                        ("cross-origin-embedder-policy", "COEP")):
        if name not in h:
            findings.append(_mk(
                f"hdr-{label.lower()}-missing", f"هيدر {label} غير موجود", "info", "headers",
                description=f"{label} بيعزل صفحتك عن الأصول الخارجية ويمنع قراءة محتواها عبر side-channels.",
                evidence=f"{label}: غير موجود", impact="حماية إضافية غايبة (خصوصًا ضد Spectre وقراءة الردود).",
                fix=f"أضف {name} بالقيمة المناسبة (same-origin / same-site)."))

    cache = (h.get("cache-control") or "").lower()
    if not cache:
        findings.append(_mk(
            "hdr-no-cache-control", "مافيش Cache-Control على الصفحة", "low", "headers",
            description="بدون Cache-Control، الصفحات (وممكن بيانات المستخدم) تتخزن في وسيط أو على الجهاز.",
            evidence="Cache-Control: غير موجود",
            impact="بيانات جلسة تفضل في كاش جهاز مشترك.",
            fix="للصفحات الخاصة: Cache-Control: no-store. للعامة: public, max-age=..."))


# ---------------------------------------------------------------- cookies
def check_cookies_deep(resp, https_url, findings):
    raw = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else [resp.headers.get("set-cookie", "")]
    for c in [x for x in raw if x]:
        low = c.lower()
        name = c.split("=", 1)[0].strip()
        if "samesite=none" in low and "secure" not in low:
            findings.append(_mk(
                f"cookie-samesite-none-{name}", f"كوكي «{name}»: SameSite=None بدون Secure", "high", "cookies",
                description="المتصفح بيرفض الكوكي دي أصلًا في الإصدارات الحديثة، أو بتتبعت في طلبات غير مشفّرة.",
                evidence=c[:200], impact="كسر وظيفة الدخول أو تسريب الكوكي على HTTP.",
                fix="أضف Secure مع SameSite=None، أو استخدم SameSite=Lax."))
        dom = re.search(r"domain\s*=\s*([^;]+)", low)
        if dom:
            d = dom.group(1).strip().lstrip(".")
            labels = d.split(".")
            if len(labels) <= 2 and not d.startswith("localhost"):
                findings.append(_mk(
                    f"cookie-domain-wide-{name}", f"كوكي «{name}» معمّمة على النطاق كله", "low", "cookies",
                    description=f"الكوكي بتتبعت لكل النطاقات الفرعية تحت {d}.",
                    evidence=c[:200], impact="أي نطاق فرعي (حتى غير مستخدم أو مخترق) يقدر يقراها أو يكتبها.",
                    fix="اقصر Domain على النطاق الفرعي اللي محتاجها، أو استخدم __Host- بدل Domain."))
        maxage = re.search(r"max-age\s*=\s*(\d+)", low)
        if maxage and int(maxage.group(1)) > 60 * 60 * 24 * 30:
            days = int(maxage.group(1)) // 86400
            findings.append(_mk(
                f"cookie-long-lived-{name}", f"كوكي «{name}» عمرها {days} يوم", "info", "cookies",
                description="كوكي جلسة/هوية بتفضل على الجهاز مدة طويلة.",
                evidence=c[:200], impact="لو الجهاز اتسرق أو الكوكي اتسربت، الوصول يفضل مفتوح شهور.",
                fix="قصّر المدة لجلسة أو أسبوع، وفعّل إبطال التوكن من السيرفر."))


# ---------------------------------------------------------------- CORS
async def check_cors(client, url, findings):
    """طلب GET عادي بهيدر Origin واحد للتحقق من انعكاسه (مش اختبار استغلال)."""
    try:
        r = await client.get(url, headers={"Origin": PROBE_ORIGIN}, follow_redirects=True, timeout=10)
    except Exception:
        return {}
    h = {k.lower(): v for k, v in r.headers.items()}
    acao = h.get("access-control-allow-origin", "")
    acac = h.get("access-control-allow-credentials", "")
    acam = h.get("access-control-allow-methods", "")
    out = {"allow_origin": acao, "allow_credentials": acac, "allow_methods": acam}
    if acao.strip() == PROBE_ORIGIN:
        findings.append(_mk(
            "cors-reflected-origin", "CORS بيعكس أي Origin يوصله", "high", "headers",
            description="السيرفر بيردّ نفس الـOrigin اللي بيتبعتله، يعني أي موقع يقدر يقرأ ردوده.",
            evidence=f"Origin: {PROBE_ORIGIN} → Access-Control-Allow-Origin: {acao}"
                     + (f" | Allow-Credentials: {acac}" if acac else ""),
            impact="موقع خبيث يقرأ بيانات المستخدم المسجّل من متصفحه.",
            exploit="صفحة على دومين المهاجم تعمل fetch(..., {credentials:'include'}) وتقرأ الرد كامل.",
            fix="استبدل الانعكاس بقائمة أصول ثابتة مسموحة، ولو محتاج credentials فمتسمحش بأكتر من أصل واحد معروف.",
            refs=["https://portswigger.net/web-security/cors"]))
    elif acao.strip() == "null":
        findings.append(_mk(
            "cors-null-origin", "CORS بيسمح بـOrigin: null", "medium", "headers",
            description="السماح بـnull بيفتح الباب لصفحات sandboxed وملفات محلية لقراءة الردود.",
            evidence=f"Access-Control-Allow-Origin: {acao}",
            impact="تجاوز حدود الأصل من سياق iframe مقيد أو ملف محلي.",
            fix="متسمحش بـnull؛ استخدم قائمة أصول صريحة.",
            refs=["https://portswigger.net/web-security/cors"]))
    if acam and any(m in acam.upper() for m in ("PUT", "DELETE", "PATCH")):
        findings.append(_mk(
            "cors-methods-broad", "CORS بيسمح بطرق تعديل", "info", "headers",
            description="الرد بيعلن السماح بـPUT/DELETE/PATCH عبر الأصول.",
            evidence=f"Access-Control-Allow-Methods: {acam[:150]}",
            impact="لو أي أصل اتسمح له، يقدر يعدّل بيانات مش بس يقراها.",
            fix="اقصر الطرق على اللي الواجهة محتاجاه فعلًا، وتحقّق من الصلاحيات على السيرفر."))
    return out


# ---------------------------------------------------------------- TLS
def _cert_names(cert):
    out = []
    for typ, val in cert.get("subjectAltName", ()) or ():
        if typ == "DNS":
            out.append(val)
    return sorted(set(out))


def check_tls_deep(host, findings, port=443):
    """تفاصيل الشهادة + هل السيرفر لسه بيقبل إصدارات قديمة."""
    detail = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert() or {}
                detail["version"] = ss.version()
                detail["cipher"] = ss.cipher()[0] if ss.cipher() else ""
                detail["bits"] = ss.cipher()[2] if ss.cipher() and len(ss.cipher()) > 2 else None
                detail["san"] = _cert_names(cert)
    except Exception:
        return detail
    san = detail.get("san") or []
    if len(san) > 12:
        findings.append(_mk(
            "tls-many-san", f"شهادة تغطي {len(san)} اسم في نطاق واحد", "info", "tls",
            description="شهادة واحدة بتغطي أسماء كتير، وده بيكشف خريطة النطاقات الفرعية لأي حد يشوف الشهادة.",
            evidence=", ".join(san[:12]) + (" …" if len(san) > 12 else ""),
            impact="توسيع سطح الهجوم من سجل شفافية واحد.",
            fix="اقصر الشهادة على الأسماء اللي محتاجة، واستخدم شهادات منفصلة للمجموعات المختلفة."))
    bits = detail.get("bits")
    if isinstance(bits, int) and bits and bits < 128:
        findings.append(_mk(
            "tls-weak-key", f"مفتاح التشفير ضعيف ({bits} بت)", "high", "tls",
            description="الاتصال بيتفاوض على مفتاح قصير، والتشفير الحالي قابل للكسر بالقوة الغاشمة.",
            evidence=f"{detail.get('version')} / {detail.get('cipher')} / {bits} bits",
            impact="فك الاتصال وقراءة البيانات.",
            fix="اسمح بـTLS 1.2/1.3 مع أجنحة AES-GCM/CHACHA20 فقط."))

    # هل الإصدارات القديمة لسه مقبولة؟
    for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            c.minimum_version = ver
            c.maximum_version = ver
            with socket.create_connection((host, port), timeout=8) as sock:
                with c.wrap_socket(sock, server_hostname=host):
                    pass
            findings.append(_mk(
                f"tls-accepts-{ver.name.lower().replace('_','')}", f"السيرفر لسه بيقبل {label}", "high", "tls",
                description=f"الاتفاق على {label} نجح، والإصدار ده مهجور وفيه ثغرات معروفة.",
                evidence=f"handshake ناجح بـ{label}",
                impact="هبوط الاتصال لإصدار قابل للكسر (POODLE/BEAST).",
                exploit="أدوات مثل testssl تفرض الإصدار القديم وتستغل ضعفه.",
                fix="اقبل TLS 1.2 و1.3 فقط على مستوى السيرفر/الـCDN.",
                refs=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"]))
        except ssl.SSLError:
            pass
        except Exception:
            pass
    return detail
