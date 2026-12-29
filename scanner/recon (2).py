"""استطلاع سلبي أعمق: DNS وبريد، سجلات الشفافية، WHOIS، security.txt، وبصمة التقنيات.

كل حاجة هنا قراءة عامة: استعلامات DNS، واجهات عامة (crt.sh / RDAP / Wayback)،
وطلبات GET لملفات عامة معروفة. مفيش أي محاولة استغلال ولا مسارات مخمّنة حساسة.
"""
import asyncio, re

import httpx

from .models import Finding

UA = "Raqib-Scanner/1.0 (passive recon; +https://github.com/minasar326-rgb/raqib)"
DOH = "https://cloudflare-dns.com/dns-query"

DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "mail", "dkim")
MAIL_PROVIDERS = [
    ("Google Workspace", ("google.com", "googlemail.com", "aspmx.l.google.com")),
    ("Microsoft 365", ("outlook.com", "protection.outlook.com", "microsoft.com")),
    ("Zoho", ("zoho.com", "zoho.eu")),
    ("Yandex", ("yandex.net", "yandex.ru")),
    ("Proton", ("protonmail.ch", "proton.me")),
    ("Mailgun", ("mailgun.org",)),
    ("SendGrid", ("sendgrid.net",)),
    ("Amazon SES", ("amazonses.com",)),
    ("Cloudflare Email", ("cloudflare",)),
]
WAF_SIGNATURES = [
    ("Cloudflare", ("server:cloudflare", "__cf_bm", "cf-ray", "cf_clearance")),
    ("Akamai", ("akamai", "ak-bmsc", "akamai-ghost")),
    ("Imperva/Incapsula", ("incap_ses", "visid_incap", "x-iinfo", "imperva")),
    ("Sucuri", ("x-sucuri-id", "sucuri")),
    ("AWS CloudFront/WAF", ("x-amz-cf-id", "awselb", "cloudfront")),
    ("Azure Front Door", ("x-azure-ref", "azurefd")),
    ("Fastly", ("x-served-by", "fastly")),
    ("F5 BIG-IP", ("bigipserver", "x-wa-info")),
    ("Barracuda", ("barra", "barracuda")),
    ("ModSecurity", ("mod_security", "modsecurity")),
    ("Wordfence", ("wordfence",)),
    ("Vercel Edge", ("x-vercel-id", "vercel")),
    ("Netlify Edge", ("x-nf-request-id", "netlify")),
]


def _mk(fid, title, severity, category, **kw):
    return Finding(id=fid, title=title, severity=severity, category=category, **kw)


async def _doh(client, name, rtype):
    try:
        r = await client.get(DOH, params={"name": name, "type": rtype},
                             headers={"accept": "application/dns-json"}, timeout=8)
        return [a.get("data", "") for a in (r.json().get("Answer") or [])]
    except Exception:
        return []


def _txt_join(rows):
    return " ".join((r or "").replace('" "', "").strip('"') for r in rows)


# ---------------------------------------------------------------- DNS + mail
async def dns_mail(client, domain, findings):
    a, aaaa, mx, ns, txt, soa, caa = await asyncio.gather(
        _doh(client, domain, "A"), _doh(client, domain, "AAAA"),
        _doh(client, domain, "MX"), _doh(client, domain, "NS"),
        _doh(client, domain, "TXT"), _doh(client, domain, "SOA"),
        _doh(client, domain, "CAA"))
    txt_all = _txt_join(txt)
    mx_blob = " ".join(mx).lower()
    provider = next((n for n, keys in MAIL_PROVIDERS if any(k in mx_blob for k in keys)), "")
    wildcard = False
    if not a:
        rnd = "raqib-wildcard-probe-" + str(abs(hash(domain)) % 100000)
        wildcard = bool(await _doh(client, rnd + "." + domain, "A"))

    findings.append(_mk(
        "recon-dns-records", "سجلات DNS الأساسية", "info", "recon",
        description=f"A: {len(a)} · AAAA: {len(aaaa)} · MX: {len(mx)} · NS: {len(ns)} · TXT: {len(txt)} · CAA: {len(caa)}"
                    + (f" · مزوّد البريد: {provider}" if provider else "")
                    + (f" · NS: {', '.join(ns[:3])}" if ns else "")
                    + (f" · SOA: {soa[0][:80]}" if soa else ""),
        evidence=f"A={a[:3]} | MX={mx[:3]} | NS={ns[:3]}",
        impact="خريطة البنية التحتية — سياق للفحص.", fix="-"))
    if wildcard:
        findings.append(_mk(
            "recon-wildcard-dns", "النطاق بيرد على أي اسم فرعي (Wildcard DNS)", "info", "recon",
            description="أي اسم عشوائي تحت النطاق بيرجع IP، وده بيصعّب التمييز بين نطاق شغال ووهمي.",
            evidence=f"A لاسم عشوائي تحت {domain} رجع نتيجة",
            impact="بيخفي النطاقات المهجورة ويخلط نتائج الاكتشاف.",
            fix="امنع الـwildcard إلا لو مستخدم عن قصد، وسجّل النطاقات الفعلية."))

    spf = [t for t in txt if "v=spf1" in t]
    if spf:
        s = spf[0]
        lookups = len(re.findall(r"\b(include|a|mx|ptr|exists|redirect)\b", s))
        if lookups > 10:
            findings.append(_mk(
                "recon-spf-lookups", f"سجل SPF بيتجاوز حد الـ10 استعلامات ({lookups})", "medium", "recon",
                description="RFC 7208 بيمنع أكتر من 10 استعلامات DNS داخل SPF؛ لو تعدّيتهم، الفحص بيرجع permerror "
                            "والبريد الشرعي بيتعامل معاه كأنه غير مصرّح.",
                evidence=s[:250], impact="بريد شرعي بيترفض أو بينزل للسبام، وسياسة SPF بتبقى غير فعّالة.",
                fix="قلّل الـinclude (اجمع المسجلين في include واحد) واستخدم مسطّح SPF (flattening).",
                refs=["https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4"]))
        if "?all" in s:
            findings.append(_mk(
                "recon-spf-neutral", "سجل SPF بـ?all (بدون أي سياسة)", "medium", "recon",
                description="?all معناها «مفيش رأي» — السجل مش بيحمي من أي انتحال.",
                evidence=s[:200], impact="أي سيرفر يبعت بريد باسم النطاق ويمرّ.",
                fix="استخدم ~all أو -all بعد حصر المرسلين."))

    dmarc = _txt_join(await _doh(client, "_dmarc." + domain, "TXT"))
    if "v=DMARC1" in dmarc:
        p = re.search(r"\bp\s*=\s*(\w+)", dmarc)
        sp = re.search(r"\bsp\s*=\s*(\w+)", dmarc)
        pct = re.search(r"\bpct\s*=\s*(\d+)", dmarc)
        notes = [f"p={p.group(1) if p else '?'}"]
        if sp:
            notes.append(f"sp={sp.group(1)}")
        if pct:
            notes.append(f"pct={pct.group(1)}")
        if p and p.group(1).lower() == "none":
            notes.append("وضع مراقبة فقط")
        if not re.search(r"\brua\s*=", dmarc):
            findings.append(_mk(
                "recon-dmarc-no-rua", "DMARC من غير عنوان تقارير (rua)", "low", "recon",
                description="مفيش rua=، فمش هتوصلك تقارير عن محاولات الانتحال باسم نطاقك.",
                evidence=dmarc[:250], impact="بتضيّع دليل على هجمات تصيّد باسمك.",
                fix="أضف rua=mailto:dmarc@yourdomain وأرصده أسبوعيًا."))
        findings.append(_mk(
            "recon-dmarc-policy", "سياسة DMARC", "info", "recon",
            description=" · ".join(notes), evidence=dmarc[:250],
            impact="تحدد مصير البريد المنتحل.", fix="-"))

    dkim_found, dkim_revoked = [], []
    for sel in DKIM_SELECTORS:
        v = _txt_join(await _doh(client, f"{sel}._domainkey.{domain}", "TXT"))
        if not v:
            continue
        key = re.search(r"p\s*=\s*([A-Za-z0-9+/=]{16,})", v)
        if key:
            dkim_found.append(sel)
        elif re.search(r"p\s*=\s*(;|$)", v):
            dkim_revoked.append(sel)
    if dkim_revoked and not dkim_found:
        findings.append(_mk(
            "recon-dkim-revoked", "سجل DKIM موجود بمفتاح فاضي (مفتاح ملغي)", "low", "recon",
            description="سجلات DKIM على المحدّدات " + ", ".join(dkim_revoked[:4]) +
                        " فيها p= فاضي، وده معناه إن المفتاح ملغي أو مش منشور — البريد مش موقّع فعليًا.",
            evidence=f"{dkim_revoked[0]}._domainkey → v=DKIM1; p=",
            impact="مفيش توقيع رقمي على البريد الصادر، فيسهل انتحال اسم النطاق.",
            fix="انشر المفتاح العام الحقيقي (p=...) من مزوّد البريد على المحدّد المستخدم."))
    if not dkim_found and not dkim_revoked:
        findings.append(_mk(
            "recon-dkim-missing", "مافيش سجل DKIM على المحدّدات الشائعة", "low", "recon",
            description="مفيش مفتاح DKIM على المحدّدات المعروفة (default, google, selector1...)، "
                        "فالبريد الصادر مش موقّع رقميًا (أو المحدّد مختلف).",
            evidence=f"المحدّدات المجرّبة: {', '.join(DKIM_SELECTORS[:5])}",
            impact="صعوبة إثبات إن البريد جاي منك فعلًا، وزيادة فرص التصيّد باسمك.",
            fix="فعّل DKIM عند مزوّد البريد وانشر المفتاح العام على المحدّد اللي بيديه لك.",
            refs=["https://www.rfc-editor.org/rfc/rfc6376"]))

    mta = _txt_join(await _doh(client, "_mta-sts." + domain, "TXT"))
    if "v=STSv1" not in mta:
        findings.append(_mk(
            "recon-mta-sts-missing", "مافيش MTA-STS (تشفير البريد الوارد إلزامي)", "low", "recon",
            description="بدون MTA-STS، السيرفرات اللي بتبعتلك بريد مش ملزمة تستخدم TLS، فممكن توصلك بريد على قناة غير مشفّرة.",
            evidence="_mta-sts TXT: غير موجود", impact="اعتراض/تنزيل البريد الوارد على الشبكة.",
            fix="انشر _mta-sts TXT وسياسة https://mta-sts.<domain>/.well-known/mta-sts.txt.",
            refs=["https://www.rfc-editor.org/rfc/rfc8461"]))
    if "v=TLSRPTv1" not in _txt_join(await _doh(client, "_smtp._tls." + domain, "TXT")):
        findings.append(_mk(
            "recon-tls-rpt-missing", "مافيش TLS-RPT (تقارير فشل تشفير البريد)", "info", "recon",
            description="مفيش تقارير عن محاولات إرسال بريد لك بدون تشفير.",
            evidence="_smtp._tls TXT: غير موجود", impact="بتضيّع مؤشرات على اعتراض البريد.",
            fix="أضف TXT على _smtp._tls: v=TLSRPTv1; rua=mailto:tlsrpt@yourdomain"))
    return {"provider": provider, "mx": mx[:5], "ns": ns[:5], "a": a[:5], "dkim": dkim_found}


# ---------------------------------------------------------------- robots / sitemap / security.txt
async def well_known(client, base, findings):
    out = {}
    for path, label in (("/security.txt", "security.txt"), ("/.well-known/security.txt", "security.txt")):
        r = None
        try:
            r = await client.get(base + path, follow_redirects=True, timeout=10)
        except Exception:
            continue
        if r is not None and r.status_code == 200 and ("contact" in r.text.lower() or "policy" in r.text.lower()):
            out["security_txt"] = path
            exp = re.search(r"expires\s*:\s*([0-9T:\-Z\.]+)", r.text, re.I)
            contact = re.search(r"contact\s*:\s*(\S+)", r.text, re.I)
            findings.append(_mk(
                "recon-security-txt", "security.txt موجود", "info", "recon",
                description=f"الموقع بيعلن قناة للإبلاغ عن الثغرات عبر {path}."
                            + (f" جهة الاتصال: {contact.group(1)}" if contact else ""),
                evidence=r.text[:300], impact="ممارسة جيدة — بتسرّع الإبلاغ المسؤول.",
                fix="-", refs=["https://www.rfc-editor.org/rfc/rfc9116"]))
            break
    if "security_txt" not in out:
        findings.append(_mk(
            "recon-no-security-txt", "مافيش security.txt", "info", "recon",
            description="مفيش ملف /.well-known/security.txt يحدد إزاي حد يبلّغك عن ثغرة.",
            evidence="GET /.well-known/security.txt → 404",
            impact="الباحثين مش هيلاقوا قناة إبلاغ، فممكن ينشروا الثغرة أو يبيعوها.",
            fix="أضف /.well-known/security.txt فيه Contact وExpires وPolicy.",
            refs=["https://www.rfc-editor.org/rfc/rfc9116"]))

    try:
        r = await client.get(base + "/sitemap.xml", follow_redirects=True, timeout=10)
        if r.status_code == 200 and ("<urlset" in r.text[:3000] or "<sitemapindex" in r.text[:3000]):
            urls = re.findall(r"<loc>([^<]+)</loc>", r.text)
            out["sitemap"] = len(urls)
            findings.append(_mk(
                "recon-sitemap", "خريطة الموقع (sitemap.xml) متاحة", "info", "recon",
                description=f"الخريطة بتعلن {len(urls)} رابط، ودي بتوسّع خريطة الصفحات المتاحة لأي حد.",
                evidence=" · ".join(urls[:6]), impact="سياق لجرد الصفحات؛ تأكد إن مفيش صفحات داخلية فيها.",
                fix="شيل أي مسار داخلي أو إداري من الخريطة العامة."))
    except Exception:
        pass
    return out


# ---------------------------------------------------------------- CT + subdomains
TAKEOVER_SIGNS = {
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "s3.amazonaws.com": "NoSuchBucket",
    "azurewebsites.net": "404 Web Site not found",
    "cloudfront.net": "Bad request",
    "netlify.app": "Not Found - Request ID",
    "surge.sh": "project not found",
    "bitbucket.io": "Repository not found",
    "pantheonsite.io": "The gods are wise",
    "readthedocs.io": "unknown to Read the Docs",
    "wordpress.com": "doesn’t exist",
    "webflow.io": "The page you are looking for doesn’t exist",
}
ENV_WORDS = ("dev", "staging", "stage", "test", "uat", "demo", "admin", "internal", "backup", "old", "beta")


async def _crtsh(client, domain):
    names = set()
    try:
        r = await client.get("https://crt.sh/", params={"q": "%." + domain, "output": "json"}, timeout=25)
        if r.status_code == 200:
            for row in r.json():
                for n in str(row.get("name_value", "")).split("\n"):
                    n = n.strip().lower().lstrip("*.")
                    if n.endswith(domain) and "@" not in n and len(n) < 120:
                        names.add(n)
    except Exception:
        pass
    return names


async def _certspotter(client, domain):
    names = set()
    try:
        r = await client.get("https://api.certspotter.com/v1/issuances",
                             params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                             timeout=20)
        if r.status_code == 200:
            for row in r.json():
                for n in row.get("dns_names", []) or []:
                    n = str(n).lower().lstrip("*.")
                    if n.endswith(domain) and "@" not in n and len(n) < 120:
                        names.add(n)
    except Exception:
        pass
    return names


async def subdomains(client, domain, findings, limit=25):
    names = await _crtsh(client, domain)
    if len(names) < 5:
        names |= await _certspotter(client, domain)
    names.discard(domain)
    if not names:
        findings.append(_mk(
            "recon-ct-none", "مفيش نطاقات فرعية في سجلات الشفافية", "info", "recon",
            description="سجلات شفافية الشهادات مارجّعتش أسماء إضافية تحت النطاق.",
            evidence="crt.sh + certspotter: لا نتائج", impact="سياق.", fix="-"))
        return {"count": 0, "alive": [], "takeover": []}

    picked = sorted(names)[:limit]
    alive, takeover = [], []
    sem = asyncio.Semaphore(8)

    async def probe(h):
        async with sem:
            cname = await _doh(client, h, "CNAME")
            addr = await _doh(client, h, "A") if not cname else []
            if not cname and not addr:
                return
            chain = " ".join(cname).lower().rstrip(".")
            alive.append({"host": h, "cname": chain})
            for svc, sig in TAKEOVER_SIGNS.items():
                if svc in chain:
                    try:
                        r = await client.get(f"https://{h}/", timeout=8, follow_redirects=True)
                        body = (r.text or "")[:4000]
                        if sig.lower() in body.lower():
                            takeover.append({"host": h, "service": svc, "sign": sig})
                    except Exception:
                        pass
                    break

    await asyncio.gather(*[probe(h) for h in picked])
    env = [x["host"] for x in alive if any(w in x["host"].split(".")[0] for w in ENV_WORDS)]

    findings.append(_mk(
        "recon-subdomains", f"سطح الهجوم: {len(names)} نطاق فرعي في سجلات الشفافية", "info", "recon",
        description=f"اتفحص {len(picked)} اسم، منهم {len(alive)} بيرد فعلًا."
                    + (f" أسماء بيئة/إدارة: {', '.join(env[:6])}" if env else ""),
        evidence=" · ".join(x["host"] for x in alive[:10]) or "لا يوجد",
        impact="كل نطاق فرعي هو باب إضافي؛ غير المستخدم منها أخطر من المستخدم.",
        fix="احصر النطاقات الفعلية، شيل سجلات DNS المهجورة، وراقب سجلات الشفافية."))
    if env:
        findings.append(_mk(
            "recon-env-subdomains", "نطاقات بيئة/إدارة مكشوفة", "low", "recon",
            description="أسماء بتشير لبيئات تطوير أو إدارة: " + ", ".join(env[:8]),
            evidence=" · ".join(env[:8]),
            impact="بيئات التطوير عادةً أضعف حماية (تصحيح مفعّل، مصادقة أضعف).",
            fix="اقفلها بـIP allowlist أو Basic Auth، أو شيلها من DNS العام."))
    for t in takeover:
        findings.append(_mk(
            f"recon-takeover-{t['host']}", f"احتمال اختطاف نطاق فرعي: {t['host']}", "high", "recon",
            description=f"النطاق بيشاور على {t['service']} والخدمة بترد إن الاسم غير مسجّل عندها — "
                        "أي حد يقدر ينشئ مشروع بنفس الاسم ويستولي على النطاق.",
            evidence=f"{t['host']} → {t['service']} :: «{t['sign']}»",
            impact="استضافة صفحات تصيّد على نطاقك، وسرقة الكوكيز المعمّمة على النطاق الأب.",
            exploit="تسجيل نفس الاسم على الخدمة المجانية، وبعدها كل زيارة للنطاق بتروح لمحتوى المهاجم.",
            fix="امسح سجل CNAME العالق من DNS، أو احجز الاسم على الخدمة من جديد.",
            refs=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover"]))
    return {"count": len(names), "alive": [x["host"] for x in alive][:20],
            "takeover": [t["host"] for t in takeover], "env": env[:10]}


# ---------------------------------------------------------------- WHOIS / RDAP
async def whois(client, domain, findings):
    info = {}
    try:
        r = await client.get(f"https://rdap.org/domain/{domain}", timeout=15, follow_redirects=True)
        if r.status_code != 200:
            return info
        j = r.json()
    except Exception:
        return info
    events = {e.get("eventAction"): e.get("eventDate", "") for e in (j.get("events") or [])}
    registrar = ""
    for ent in (j.get("entities") or []):
        if "registrar" in (ent.get("roles") or []):
            for v in (ent.get("vcardArray") or [None, []])[1]:
                if v and v[0] == "fn":
                    registrar = v[3]
                    break
    status = j.get("status") or []
    info = {"registrar": registrar, "created": events.get("registration", ""),
            "expires": events.get("expiration", ""), "status": status,
            "ns": [n.get("ldhName", "") for n in (j.get("nameservers") or [])]}
    exp = info["expires"][:10]
    if exp:
        try:
            import datetime as _dt
            d = (_dt.date.fromisoformat(exp) - _dt.date.today()).days
            if d < 0:
                findings.append(_mk("recon-domain-expired", "النطاق منتهي", "critical", "recon",
                                    description=f"تاريخ انتهاء التسجيل {exp} ومضى.",
                                    evidence=f"expiration={exp}", impact="النطاق معرّض للاستحواذ وأي حاجة عليه بتقع.",
                                    fix="جدّد التسجيل فورًا وفعّل التجديد التلقائي."))
            elif d < 45:
                findings.append(_mk("recon-domain-expiring", f"تجديد النطاق بعد {d} يوم", "medium", "recon",
                                    description=f"تاريخ الانتهاء {exp}. لو التسجيل سقط، أي حد يقدر يحجزه.",
                                    evidence=f"expiration={exp} · registrar={registrar}",
                                    impact="فقدان النطاق = فقدان الموقع والبريد وهوية العلامة.",
                                    fix="جدّد الآن لعدة سنوات وفعّل auto-renew وأضف بطاقة سارية."))
        except Exception:
            pass
    norm = [str(x).lower().replace(" ", "").replace("-", "").replace("_", "") for x in status]
    locked = any("transferprohibited" in x for x in norm)
    if not locked:
        findings.append(_mk("recon-domain-unlocked", "النطاق مش مقفول ضد النقل (Transfer Lock)", "low", "recon",
                            description="مافيش clientTransferProhibited، فلو حد وصل لكود النقل من البريد يقدر ينقل النطاق.",
                            evidence=f"status: {', '.join(status[:6]) or 'غير محدد'}",
                            impact="اختطاف النطاق (Domain Hijacking) عبر اعتراض بريد المسؤول.",
                            fix="فعّل Registrar Lock من لوحة المسجّل، وفعّل 2FA على حساب المسجّل.",
                            refs=["https://owasp.org/www-community/attacks/Domain_Hijacking"]))
    findings.append(_mk("recon-whois", "بيانات تسجيل النطاق (WHOIS/RDAP)", "info", "recon",
                        description=f"المسجّل: {registrar or 'مخفي'} · الإنشاء: {info['created'][:10] or '—'} · "
                                    f"الانتهاء: {exp or '—'} · NS: {', '.join(info['ns'][:3]) or '—'}",
                        evidence=f"status: {', '.join(status[:5])}",
                        impact="سياق — يساعد في تقييم عمر النطاق وملكيته.", fix="-"))
    return info


# ---------------------------------------------------------------- WAF
def waf(headers, findings):
    blob = " ".join(f"{k.lower()}:{v}" for k, v in headers.items()).lower()
    for name, keys in WAF_SIGNATURES:
        if any(k in blob for k in keys):
            findings.append(_mk("recon-waf", f"حماية أمام الموقع: {name}", "info", "recon",
                                description=f"الردود فيها بصمة {name}، يعني فيه طبقة CDN/WAF قبل السيرفر.",
                                evidence=", ".join(k for k in keys if k in blob)[:200],
                                impact="طبقة حماية إضافية — بس متعتمدش عليها لوحدها.",
                                fix="-"))
            return name
    findings.append(_mk("recon-no-waf", "مافيش أثر لـWAF/CDN أمام الموقع", "info", "recon",
                        description="مفيش بصمة لأي WAF معروف في الردود.",
                        evidence="الهيدرز والكوكيز مفيهاش بصمة WAF",
                        impact="الحماية من الهجمات الآلية (bots، حقن جماعي) بتقع على السيرفر نفسه.",
                        fix="لو الموقع عام، حط CDN/WAF مجاني (Cloudflare) قبل السيرفر."))
    return ""


# ---------------------------------------------------------------- tech fingerprint
# (اسم المكتبة، نمط استخراج الإصدار من الـHTML أو رابط السكربت، أقل إصدار آمن، CVE المعروفة قبل الإصدار الآمن)
LIBS = [
    ("jQuery", r"jquery[.\-/]?v?(\d+\.\d+(?:\.\d+)?)", "3.5.0",
     ["CVE-2020-11022", "CVE-2020-11023", "CVE-2019-11358"]),
    ("Bootstrap", r"bootstrap[.\-/]?v?(\d+\.\d+(?:\.\d+)?)", "3.4.1", ["CVE-2019-8331"]),
    ("Lodash", r"lodash[.\-/]?v?(\d+\.\d+(?:\.\d+)?)", "4.17.21", ["CVE-2021-23337"]),
    ("Moment.js", r"moment[.\-/]?v?(\d+\.\d+(?:\.\d+)?)", "2.29.4", ["CVE-2022-31129"]),
    ("AngularJS", r"angular(?:\.min)?[.\-/]?v?(1\.\d+\.\d+)", "1.8.3", ["EOL-ANGULARJS"]),
    ("DOMPurify", r"dompurify[.\-/]?v?(\d+\.\d+(?:\.\d+)?)", "2.4.0", []),
    ("Handlebars", r"handlebars[.\-/]?v?(\d+\.\d+(?:\.\d+)?)", "4.7.7", ["CVE-2021-23369"]),
    ("CKEditor 4", r"ckeditor[.\-/]?v?(\d+\.\d+(?:\.\d+)?)", "4.25.0", []),
]
SERVER_HINTS = [
    (r"x-powered-by.*?php[/ ]?(\d+\.\d+(?:\.\d+)?)", "PHP", "8.1.0"),
    (r"^nginx[/ ]?(\d+\.\d+(?:\.\d+)?)", "nginx", "1.24.0"),
    (r"^apache[/ ]?(\d+\.\d+(?:\.\d+)?)", "Apache", "2.4.58"),
    (r"x-aspnet-version[: ](\d+\.\d+(?:\.\d+)?)", "ASP.NET", "4.8"),
]
CMS_HINTS = [
    (r'name="generator" content="WordPress (\d+\.\d+(?:\.\d+)?)"', "WordPress", "6.4"),
    (r"wp-content|wp-includes", "WordPress", ""),
    (r'content="Drupal (\d+)"', "Drupal", "10"),
    (r"/_next/static", "Next.js", ""),
    (r"__NEXT_DATA__", "Next.js", ""),
    (r"laravel_session", "Laravel", ""),
    (r"csrfmiddlewaretoken", "Django", ""),
]


def _vtuple(s):
    try:
        return tuple(int(x) for x in re.findall(r"\d+", s)[:3])
    except Exception:
        return (0,)


def fingerprint(html, headers, js_urls, findings):
    html = html or ""
    blob = html + " " + " ".join(js_urls or [])
    h = {k.lower(): v for k, v in (headers or {}).items()}
    found, outdated = {}, []
    for name, pat, safe, cves in LIBS:
        m = re.search(pat, blob, re.I)
        if m:
            ver = m.group(1)
            found[name] = ver
            if safe and _vtuple(ver) < _vtuple(safe):
                outdated.append((name, ver, safe, cves))
    for pat, name, safe in CMS_HINTS:
        m = re.search(pat, html, re.I)
        if m:
            ver = m.group(1) if m.groups() else ""
            found[name] = ver or "غير محدد"
            if safe and ver and _vtuple(ver) < _vtuple(safe):
                outdated.append((name, ver, safe, []))
    server_blob = " ".join(f"{k}:{v}" for k, v in h.items()).lower()
    for pat, name, safe in SERVER_HINTS:
        m = re.search(pat, server_blob, re.I | re.M)
        if m:
            ver = m.group(1)
            found[name] = ver
            if _vtuple(ver) < _vtuple(safe):
                outdated.append((name, ver, safe, []))

    if found:
        findings.append(_mk(
            "recon-tech", "بصمة التقنيات والإصدارات", "info", "recon",
            description=" · ".join(f"{k} {v}".strip() for k, v in found.items()),
            evidence=(h.get("server", "") + " | " + h.get("x-powered-by", "")).strip(" |")[:200] or "من الصفحة وروابط السكربتات",
            impact="الإصدارات المكشوفة بتحدد الثغرات المعروفة اللي تنطبق عليك.",
            fix="شيل هيدرز الإصدار، وحدّث المكتبات، واستخدم تجزئة الملفات بدل أرقام الإصدار."))
    for name, ver, safe, cves in outdated:
        findings.append(_mk(
            f"recon-outdated-{name.lower().replace(' ', '-').replace('.', '')}",
            f"مكوّن قديم: {name} {ver}", "medium", "recon",
            description=f"{name} بالإصدار {ver} أقدم من {safe}، وفيه ثغرات معروفة في الإصدارات دي.",
            evidence=f"{name} {ver} (أقل إصدار آمن: {safe})",
            impact="ثغرات معروفة قابلة للاستغلال من المتصفح لو المكوّن في الواجهة.",
            fix=f"حدّث {name} لـ{safe} أو أحدث.",
            refs=[f"https://nvd.nist.gov/vuln/detail/{c}" for c in cves[:3]],
            cve=cves[0] if cves else None))
    return found


# ---------------------------------------------------------------- Wayback (passive)
INTERESTING = ("admin", "api", "backup", ".env", ".git", "config", "db", "sql", "staging", "test",
               "phpmyadmin", "server-status", "upload", "private", "internal", "debug")
PARAM_HINTS = ("id=", "file=", "url=", "redirect=", "next=", "path=", "page=", "q=", "cmd=", "download=")


async def wayback(client, domain, findings, limit=400):
    try:
        r = await client.get("https://web.archive.org/cdx/search/cdx",
                             params={"url": f"*.{domain}/*", "output": "json", "fl": "original",
                                     "collapse": "urlkey", "limit": str(limit), "filter": "statuscode:200"},
                             timeout=25)
        if r.status_code != 200:
            return {}
        rows = r.json()[1:]
    except Exception:
        return {}
    urls = [row[0] for row in rows if row and row[0].startswith("http")]
    if not urls:
        return {}
    paths = sorted({re.sub(r"https?://[^/]+", "", u) for u in urls})
    flagged = [p for p in paths if any(k in p.lower() for k in INTERESTING)]
    params = [p for p in paths if any(k in p.lower() for k in PARAM_HINTS)]
    findings.append(_mk(
        "recon-wayback", f"أرشيف الويب بيكشف {len(paths)} مسار قديم", "info", "recon",
        description=f"من Wayback: {len(paths)} مسار فريد، منهم {len(flagged)} مسار حساس بالاسم، "
                    f"و{len(params)} مسار فيه باراميتر.",
        evidence=" · ".join((flagged or paths)[:8]),
        impact="المسارات القديمة بتفضل شغالة كتير بعد ما تتنقل من الواجهة — راجع كل واحدة.",
        fix="اتأكد إن المسارات المؤرشفة بترجع 404 أو 401، وشيل أي نسخة قديمة من السيرفر."))
    if params:
        findings.append(_mk(
            "recon-wayback-params", "باراميترات قديمة في الأرشيف (نقاط إدخال محتملة)", "low", "recon",
            description="مسارات فيها باراميترات زي id/file/url/redirect — دي نقاط إدخال محتاجة مراجعة يدوية.",
            evidence=" · ".join(params[:8]),
            impact="لو أي واحدة منها بتوصل لقاعدة بيانات أو ملف أو تحويل، فهي ثغرة محتملة.",
            fix="راجع كل باراميتر: تحقق من النوع والصلاحيات، وامنع الوصول المباشر للملفات والتحويلات المفتوحة."))
    return {"paths": len(paths), "flagged": flagged[:15], "params": params[:15]}


# ---------------------------------------------------------------- orchestrator
async def _empty():
    return {}


async def _guarded(fn, *a, **kw):
    try:
        return await fn(*a, **kw)
    except Exception:
        return {}


async def run(client, domain, base, page_resp, js_urls, findings, progress=None):
    """يشغّل كل الاستطلاع السلبي مرة واحدة، وكل جزء بيفشل لوحده من غير ما يوقف الباقي."""
    headers = {k.lower(): v for k, v in page_resp.headers.items()} if page_resp is not None else {}
    html = page_resp.text if page_resp is not None else ""
    out = {"waf": waf(headers, findings), "tech": fingerprint(html, headers, js_urls, findings)}

    async def step(name, coro):
        if progress:
            await progress(name)
        return await coro

    from .passive import shared_platform
    platform = shared_platform(domain)
    if platform:
        findings.append(_mk(
            "recon-shared-platform", f"الموقع مستضاف على منصة مشتركة ({platform})", "info", "recon",
            description=f"النطاق تحت {platform}، فسجلات النطاق والبريد والنطاقات الفرعية بتخص المنصة مش صاحب الموقع.",
            evidence=f"host={domain} · platform={platform}",
            impact="ملاحظات DNS/WHOIS/الهيدرز هنا مسؤولية الاستضافة — بتتعرض كسياق بس.",
            fix="لو محتاج تحكم كامل في الهيدرز والبريد، استخدم دومين خاص."))
    dns_res, wk_res, sub_res, who_res, wb_res = await asyncio.gather(
        step("سجلات DNS والبريد", _guarded(dns_mail, client, domain, findings)),
        step("security.txt وsitemap", _guarded(well_known, client, base, findings)),
        step("سجلات الشفافية والنطاقات الفرعية",
             _guarded(subdomains, client, domain, findings) if not platform else _empty()),
        step("بيانات تسجيل النطاق",
             _guarded(whois, client, domain, findings) if not platform else _empty()),
        step("أرشيف الويب", _guarded(wayback, client, domain, findings)),
    )
    out.update({"dns": dns_res, "well_known": wk_res, "subdomains": sub_res,
                "whois": who_res, "wayback": wb_res})
    return out
