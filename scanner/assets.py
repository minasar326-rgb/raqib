"""جرد الأصول: اكتشاف النطاقات الفرعية + بصمة كل أصل + تقييم وضع السحابة.

اكتشاف النطاقات الفرعية سلبي بالكامل: سجلات شفافية الشهادات (crt.sh) + استعلام DNS.
بعد كده بنعمل زيارة عادية للصفحة الرئيسية لكل نطاق (طلب GET لـ«/» فقط، مش مسارات
حساسة) عشان نعرف هل هو شغال وإيه السيرفر والتقنيات الظاهرة.

فحص دلاء التخزين السحابي (S3/GCS/Azure) بيتشغّل فقط بعد إثبات ملكية النطاق.
"""
import asyncio, datetime, json, re, socket, ssl

import httpx

from .models import Finding

UA = "Raqib-Scanner/1.0 (asset inventory; +https://github.com/minasar326-rgb/raqib)"
DOH = "https://cloudflare-dns.com/dns-query"

PROVIDERS = [
    ("Cloudflare", ("cloudflare",)),
    ("Vercel", ("vercel",)),
    ("Netlify", ("netlify",)),
    ("AWS", ("cloudfront", "amazonaws", "aws")),
    ("Azure", ("azure", "microsoft", "azurewebsites")),
    ("Google Cloud", ("googleusercontent", "googleapis", "gstatic", "1e100.net")),
    ("Akamai", ("akamai", "edgekey", "edgesuite")),
    ("Fastly", ("fastly",)),
    ("Heroku", ("heroku",)),
    ("GitHub Pages", ("github.io", "githubpages")),
]


async def _doh(client, name, rtype):
    try:
        r = await client.get(DOH, params={"name": name, "type": rtype},
                             headers={"accept": "application/dns-json"}, timeout=10)
        j = r.json()
        return j.get("Answer", []) or []
    except Exception:
        return []


async def crt_names(domain):
    """أسماء النطاقات الفرعية من سجلات الشفافية."""
    names = set()
    try:
        async with httpx.AsyncClient(timeout=30, headers={"User-Agent": UA}) as c:
            r = await c.get("https://crt.sh/", params={"q": "%." + domain, "output": "json"})
            if r.status_code == 200:
                for row in r.json():
                    for n in str(row.get("name_value", "")).split("\n"):
                        n = n.strip().lower().lstrip("*.")
                        if n.endswith(domain) and "@" not in n and len(n) < 120:
                            names.add(n)
    except Exception:
        pass
    return sorted(names)


async def _fingerprint(client, host):
    out = {"host": host, "alive": False, "status": None, "server": "", "title": "",
           "provider": "", "redirect": "", "tls": False}
    for scheme in ("https", "http"):
        try:
            r = await client.get(f"{scheme}://{host}/", follow_redirects=True, timeout=10)
            out["alive"] = True
            out["status"] = r.status_code
            out["server"] = r.headers.get("server", "")
            out["provider"] = _provider_of(r.headers)
            out["redirect"] = str(r.url)
            out["tls"] = scheme == "https"
            m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
            if m:
                out["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
            return out
        except Exception:
            continue
    return out


def _provider_of(headers):
    blob = " ".join(f"{k}:{v}" for k, v in headers.items()).lower()
    for name, keys in PROVIDERS:
        if any(k in blob for k in keys):
            return name
    return ""


async def discover(domain, max_hosts=40):
    names = await crt_names(domain)
    hosts = [domain] + [n for n in names if n != domain]
    hosts = list(dict.fromkeys(hosts))[:max_hosts]
    out = []
    async with httpx.AsyncClient(headers={"User-Agent": UA}, verify=False) as client:
        sem = asyncio.Semaphore(8)

        async def one(h):
            async with sem:
                rec = await _fingerprint(client, h)
                if not rec["alive"]:
                    a = await _doh(client, h, "A")
                    if a:
                        rec["alive"] = True
                        rec["note"] = "DNS فقط (مافيش رد HTTP)"
                out.append(rec)

        await asyncio.gather(*[one(h) for h in hosts])
    out.sort(key=lambda x: (not x["alive"], x["host"]))
    return {"domain": domain, "found": len(out), "from_ct": len(names), "hosts": out}


# ---------------- وضع السحابة / البنية التحتية ----------------

async def posture(host, meta=None, allow_probe=False):
    """تقييم إعدادات البنية التحتية والسحابة من الخارج (بدون أي استغلال)."""
    meta = meta or {}
    checks = []

    def add(cid, title, status, detail, ref=""):
        checks.append({"id": cid, "title": title, "status": status, "detail": detail, "ref": ref})

    provider = meta.get("provider") or _provider_of(meta.get("headers") or {}) or ""
    async with httpx.AsyncClient(timeout=10, headers={"User-Agent": UA}) as c:
        cname = await _doh(c, host, "CNAME")
        chain = " ".join(a.get("data", "") for a in cname).lower()
        if not provider:
            provider = next((n for n, keys in PROVIDERS if any(k in chain for k in keys)), "")
        add("posture-provider", "مزوّد الاستضافة / الشبكة", "info",
            (provider or "غير معروف") + (f" — سلسلة CNAME: {chain[:80]}" if chain else ""))

        waf = provider in ("Cloudflare", "Akamai", "Fastly", "AWS", "Azure", "Google Cloud")
        add("posture-waf", "حماية CDN/WAF", "pass" if waf else "warn",
            "الأصل خلف شبكة توزيع/حماية معروفة" if waf else "مافيش أثر لـCDN أو WAF أمام الأصل",
            "CIS 9.1")

        caa = await _doh(c, host, "CAA")
        add("posture-caa", "سجل CAA (مين يقدر يطلع شهادة)", "pass" if caa else "fail",
            f"{len(caa)} سجل CAA" if caa else "مافيش سجل CAA — أي جهة إصدار شهادات تقدر تصدر شهادة للنطاق",
            "CWE-295")

        dnskey = await _doh(c, host, "DNSKEY")
        add("posture-dnssec", "DNSSEC", "pass" if dnskey else "fail",
            "النطاق موقّع بـDNSSEC" if dnskey else "مافيش توقيع DNSSEC — الردود قابلة للتلاعب (DNS spoofing)",
            "CWE-350")

        try:
            r = await c.get("https://hstspreload.org/api/v2/status", params={"domain": host}, timeout=10)
            st = r.json().get("status") if r.status_code == 200 else None
            add("posture-hsts-preload", "قائمة HSTS المسبقة", "pass" if st == "preloaded" else "warn",
                f"الحالة: {st or 'غير مدرج'}", "ASVS 9.1.1")
        except Exception:
            add("posture-hsts-preload", "قائمة HSTS المسبقة", "info", "تعذّر الاستعلام", "ASVS 9.1.1")

    # TLS 1.3 + ALPN (h2)
    try:
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                ver = ss.version()
                alpn = ss.selected_alpn_protocol() or "http/1.1"
                cert = ss.getpeercert() or {}
        add("posture-tls13", "دعم TLS 1.3", "pass" if ver == "TLSv1.3" else "warn", f"الإصدار المتفاوض عليه: {ver}", "ASVS 9.1.1")
        add("posture-http2", "HTTP/2", "pass" if alpn == "h2" else "warn", f"ALPN: {alpn}", "—")
        issuer = ""
        for part in cert.get("issuer", ()):
            for k, v in part:
                if k == "organizationName":
                    issuer = v
        add("posture-cert", "جهة إصدار الشهادة", "info", issuer or "غير معروفة", "ASVS 9.2.1")
    except Exception as e:
        add("posture-tls", "اتصال TLS", "warn", f"تعذّر التحقق: {str(e)[:80]}", "ASVS 9.1.1")

    if allow_probe:
        base = host.split(".")[0]
        names = {host.replace(".", "-"), base, host.replace(".", "")}
        for n in list(names)[:3]:
            for kind, url in (("s3", f"https://{n}.s3.amazonaws.com/?list-type=2&max-keys=1"),
                              ("gcs", f"https://storage.googleapis.com/{n}?max-keys=1"),
                              ("azure", f"https://{n}.blob.core.windows.net/?comp=list&maxresults=1")):
                try:
                    async with httpx.AsyncClient(timeout=8) as c2:
                        r = await c2.get(url)
                    if r.status_code == 200 and ("<ListBucketResult" in r.text or "<EnumerationResults" in r.text):
                        add(f"posture-bucket-{kind}-{n}", f"دلو تخزين مكشوف ({kind})", "fail",
                            f"{url} بيرجّع قائمة الملفات للعامة", "CWE-284")
                except Exception:
                    continue

    fails = [c for c in checks if c["status"] == "fail"]
    warns = [c for c in checks if c["status"] == "warn"]
    passed = [c for c in checks if c["status"] == "pass"]
    return {
        "provider": provider, "checks": checks,
        "summary": {"pass": len(passed), "warn": len(warns), "fail": len(fails), "total": len(checks)},
        "grade": "جيد" if not fails and len(warns) <= 1 else "مقبول" if not fails else "ضعيف",
    }


def posture_findings(p):
    """يحوّل إخفاقات البنية التحتية لنتائج قابلة للتتبع."""
    out = []
    mapping = {
        "posture-caa": ("cloud-no-caa", "مافيش سجل CAA للنطاق", "low",
                        "أي جهة إصدار شهادات تقدر تصدر شهادة للنطاق، وده بيسهّل هجمات اعتراض الاتصال.",
                        "أضف سجل CAA يحدد الجهات المسموح لها بإصدار الشهادات فقط."),
        "posture-dnssec": ("cloud-no-dnssec", "النطاق بدون DNSSEC", "low",
                           "بدون توقيع DNSSEC، ردود DNS قابلة للتلاعب وده بيسهّل اعتراض المرور.",
                           "فعّل DNSSEC عند مزوّد النطاق وأضف سجلات DS."),
    }
    for c in p.get("checks", []):
        if c["status"] != "fail" or c["id"] not in mapping:
            continue
        fid, title, sev, impact, fix = mapping[c["id"]]
        out.append(Finding(id=fid, title=title, severity=sev, category="posture",
                           description=c["detail"], evidence=c["detail"], impact=impact, fix=fix,
                           refs=[c.get("ref") or ""]))
    return out
