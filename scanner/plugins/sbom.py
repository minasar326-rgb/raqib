"""Dependency & SBOM Scanner (إضافة).

بيستخرج مكتبات الجافاسكريبت وإصداراتها من روابط السكربتات، ويسأل OSV
(Open Source Vulnerabilities) عن ثغرات معروفة في الإصدارات دي.

بيشتغل كإضافة: scanner/plugins/sbom.py — بيتحمّل تلقائيًا.
"""
import json
import re
from urllib.parse import urlparse

from ..models import Finding

OSV = "https://api.osv.dev/v1/query"

# (نمط في الرابط, اسم الحزمة في npm)
LIBS = [
    (r"jquery", "jquery"),
    (r"bootstrap", "bootstrap"),
    (r"lodash", "lodash"),
    (r"moment", "moment"),
    (r"axios", "axios"),
    (r"react-dom", "react-dom"),
    (r"/react[.@-]", "react"),
    (r"vue", "vue"),
    (r"angular", "angular"),
    (r"handlebars", "handlebars"),
    (r"d3", "d3"),
    (r"chart\.js|chartjs", "chart.js"),
    (r"swiper", "swiper"),
    (r"ckeditor", "ckeditor4"),
    (r"tinymce", "tinymce"),
    (r"dompurify", "dompurify"),
]

VER = re.compile(r"[@/\-](\d+\.\d+(?:\.\d+)?)")


def _detect(urls):
    found = {}
    for u in urls:
        low = u.lower()
        m = VER.search(u)
        if not m:
            continue
        ver = m.group(1)
        for pat, pkg in LIBS:
            if re.search(pat, low):
                found[pkg] = max(found.get(pkg, "0"), ver) if pkg in found else ver
                break
    return found


async def _osv(client, pkg, ver):
    try:
        r = await client.post(OSV, json={"package": {"name": pkg, "ecosystem": "npm"}, "version": ver}, timeout=15)
        if r.status_code != 200:
            return []
        return r.json().get("vulns", [])
    except Exception:
        return []


def _sev(v):
    s = (v.get("database_specific") or {}).get("severity")
    if isinstance(s, str) and s.upper() in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
        return {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium",
                "MEDIUM": "medium", "LOW": "low"}[s.upper()]
    for sev in v.get("severity", []) or []:
        sc = sev.get("score", "")
        try:
            n = float(sc.split("/")[0]) if "/" in sc else float(sc)
            if n >= 9:
                return "critical"
            if n >= 7:
                return "high"
            if n >= 4:
                return "medium"
            return "low"
        except Exception:
            pass
    return "medium"


async def check(ctx):
    html = (ctx.resp.text if ctx.resp is not None else "") or ""
    srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I)
    if not srcs:
        return
    libs = _detect(srcs)
    if not libs:
        return
    ctx.add(Finding(
        id="sbom-inventory", title="جرد المكتبات (SBOM)", severity="info", category="dependencies",
        description="المكتبات المكتشفة من روابط السكربتات: " + ", ".join(f"{k}@{v}" for k, v in libs.items()),
        evidence=" | ".join(srcs[:6]), impact="سياق لتحديد الثغرات المعروفة في المكونات.",
        exploit="-", fix="حدّث المكتبات بانتظام وثبّت الإصدارات.",
    ))
    for pkg, ver in libs.items():
        vulns = await _osv(ctx.client, pkg, ver)
        for v in vulns[:3]:
            cve = None
            for a in (v.get("aliases") or []):
                if a.startswith("CVE-"):
                    cve = a
                    break
            ctx.add(Finding(
                id="dep-" + v.get("id", pkg),
                title=f"ثغرة معروفة في {pkg} {ver}",
                severity=_sev(v),
                category="dependencies",
                description=(v.get("summary") or v.get("details", ""))[:400],
                evidence=f"{pkg}@{ver} :: {v.get('id')} :: {urlparse(ctx.base).netloc}",
                impact="استغلال الثغرة ممكن من المتصفح مباشرة لو المكتبة في الواجهة.",
                exploit="استخدام كود الاستغلال المنشور للثغرة ضد الإصدار ده (لو متاح).",
                fix=f"حدّث {pkg} لآخر إصدار آمن.",
                refs=[r for r in (v.get("references") or [])[:2] for r in [r.get("url")] if r],
                cve=cve,
            ))
