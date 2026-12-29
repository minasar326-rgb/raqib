"""ربط كل نتيجة بالمعايير العالمية: OWASP Top 10، OWASP ASVS، OWASP WSTG، CWE.

الربط قاعدة ثابتة (rule-based) مش تخمين من الموديل: كل اختبار في المنصة
متربط يدويًا بالبند المقابل في كل معيار، والتقرير بيعرض التغطية.
"""
OWASP = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}

# (بادئة المعرّف، OWASP، ASVS، WSTG، CWE)
RULES = [
    ("header-strict-transport-security", "A05", "9.1.1 / 14.4.5", "WSTG-CONF-07", "CWE-319"),
    ("header-content-security-policy", "A03", "14.4.3", "WSTG-CONF-07", "CWE-79"),
    ("header-x-frame-options", "A05", "14.4.7", "WSTG-CONF-07", "CWE-1021"),
    ("header-x-content-type-options", "A05", "14.4.4", "WSTG-CONF-07", "CWE-430"),
    ("header-referrer-policy", "A05", "14.4.6", "WSTG-CONF-07", "CWE-200"),
    ("header-permissions-policy", "A05", "14.4.8", "WSTG-CONF-07", "CWE-693"),
    ("cookie-", "A07", "3.4.1 / 3.4.3 / 3.4.4", "WSTG-SESS-02", "CWE-614"),
    ("secret-", "A02", "6.3.1 / 8.3.4", "WSTG-CONF-05", "CWE-798"),
    ("exposed-.env", "A05", "14.3.2", "WSTG-CONF-02", "CWE-538"),
    ("exposed-.git", "A05", "14.3.2", "WSTG-CONF-04", "CWE-538"),
    ("exposed-", "A05", "14.3.2", "WSTG-CONF-02", "CWE-538"),
    ("listing-", "A05", "14.3.1", "WSTG-CONF-04", "CWE-548"),
    ("firebase-", "A01", "4.1.1 / 4.2.1", "WSTG-ATHZ-02", "CWE-284"),
    ("dns-no-spf", "A05", "14.2.3", "WSTG-CONF-02", "CWE-290"),
    ("dns-spf-permissive", "A05", "14.2.3", "WSTG-CONF-02", "CWE-290"),
    ("dns-spf-softfail", "A05", "14.2.3", "WSTG-CONF-02", "CWE-290"),
    ("dns-no-dmarc", "A05", "14.2.3", "WSTG-CONF-02", "CWE-290"),
    ("dns-dmarc-none", "A05", "14.2.3", "WSTG-CONF-02", "CWE-290"),
    ("dns-info", "A05", "14.1.2", "WSTG-INFO-01", "CWE-200"),
    ("tls-old-version", "A02", "9.1.1", "WSTG-CRYP-01", "CWE-326"),
    ("tls-expired", "A02", "9.2.1", "WSTG-CRYP-01", "CWE-298"),
    ("tls-expiring", "A02", "9.2.1", "WSTG-CRYP-01", "CWE-298"),
    ("tls-info", "A02", "9.2.1", "WSTG-CRYP-01", "CWE-295"),
    ("no-https", "A02", "9.1.1", "WSTG-CRYP-03", "CWE-319"),
    ("no-https-redirect", "A02", "9.1.1", "WSTG-CRYP-03", "CWE-319"),
    ("robots-sensitive", "A05", "14.3.1", "WSTG-INFO-01", "CWE-538"),
    ("robots", "A05", "14.3.1", "WSTG-INFO-01", "CWE-200"),
    ("dep-", "A06", "14.2.1", "WSTG-CONF-11", "CWE-1104"),
    ("sbom-inventory", "A06", "14.2.1", "WSTG-CONF-11", "CWE-1104"),
    ("nuclei-", "A06", "14.2.1", "WSTG-CONF-11", "CWE-1104"),
    ("hdr-csp-", "A03", "14.4.3", "WSTG-CONF-07", "CWE-79"),
    ("hdr-hsts-", "A02", "9.1.1 / 14.4.5", "WSTG-CONF-07", "CWE-319"),
    ("hdr-xfo-", "A05", "14.4.7", "WSTG-CONF-07", "CWE-1021"),
    ("hdr-referrer-", "A05", "14.4.6", "WSTG-CONF-07", "CWE-200"),
    ("hdr-permissions-", "A05", "14.4.8", "WSTG-CONF-07", "CWE-693"),
    ("hdr-coop-missing", "A05", "14.4.9", "WSTG-CONF-07", "CWE-693"),
    ("hdr-corp-missing", "A05", "14.4.9", "WSTG-CONF-07", "CWE-693"),
    ("hdr-coep-missing", "A05", "14.4.9", "WSTG-CONF-07", "CWE-693"),
    ("hdr-no-cache-control", "A05", "14.3.3", "WSTG-ATHN-06", "CWE-525"),
    ("cors-", "A05", "14.5.3", "WSTG-CLNT-11", "CWE-942"),
    ("cookie-", "A07", "3.4.1 / 3.4.3 / 3.4.4", "WSTG-SESS-02", "CWE-614"),
    ("tls-accepts-", "A02", "9.1.1", "WSTG-CRYP-01", "CWE-326"),
    ("tls-weak-key", "A02", "9.1.1", "WSTG-CRYP-01", "CWE-326"),
    ("tls-many-san", "A05", "14.1.2", "WSTG-INFO-01", "CWE-200"),
    ("recon-dns-", "A05", "14.1.2", "WSTG-INFO-01", "CWE-200"),
    ("recon-spf-", "A05", "14.2.3", "WSTG-CONF-02", "CWE-290"),
    ("recon-dmarc-", "A05", "14.2.3", "WSTG-CONF-02", "CWE-290"),
    ("recon-dkim-", "A05", "14.2.3", "WSTG-CONF-02", "CWE-290"),
    ("recon-mta-sts-", "A02", "9.1.1", "WSTG-CONF-02", "CWE-319"),
    ("recon-tls-rpt-", "A02", "9.1.1", "WSTG-CONF-02", "CWE-319"),
    ("recon-domain-", "A05", "14.1.3", "WSTG-INFO-01", "CWE-16"),
    ("recon-whois", "A05", "14.1.2", "WSTG-INFO-01", "CWE-200"),
    ("recon-takeover-", "A05", "14.3.1", "WSTG-CONF-10", "CWE-350"),
    ("recon-subdomains", "A05", "14.1.2", "WSTG-INFO-01", "CWE-200"),
    ("recon-env-subdomains", "A05", "14.3.1", "WSTG-INFO-02", "CWE-538"),
    ("recon-wildcard-dns", "A05", "14.1.2", "WSTG-INFO-01", "CWE-200"),
    ("recon-ct-none", "A05", "14.1.2", "WSTG-INFO-01", "CWE-200"),
    ("recon-no-security-txt", "A05", "14.3.1", "WSTG-INFO-03", "CWE-1059"),
    ("recon-security-txt", "A05", "14.3.1", "WSTG-INFO-03", "CWE-1059"),
    ("recon-sitemap", "A05", "14.3.1", "WSTG-INFO-03", "CWE-200"),
    ("recon-tech", "A05", "14.2.1", "WSTG-INFO-08", "CWE-200"),
    ("recon-outdated-", "A06", "14.2.1", "WSTG-CONF-11", "CWE-1104"),
    ("recon-waf", "A05", "14.1.1", "WSTG-CONF-11", "CWE-16"),
    ("recon-no-waf", "A05", "14.1.1", "WSTG-CONF-11", "CWE-16"),
    ("recon-wayback", "A05", "14.3.1", "WSTG-INFO-05", "CWE-538"),
    ("recon-wayback-params", "A03", "12.1.1", "WSTG-INPV-01", "CWE-20"),

    ("authz-bola", "A01", "4.1.2 / 4.2.1", "WSTG-ATHZ-01", "CWE-639"),
    ("authz-noauth", "A01", "4.1.1 / 4.2.1", "WSTG-ATHZ-02", "CWE-862"),
    ("authz-", "A01", "4.1.1", "WSTG-ATHZ-04", "CWE-639"),
    ("cloud-", "A05", "14.1.1", "WSTG-CONF-11", "CWE-16"),
    ("posture-", "A05", "14.1.1", "WSTG-CONF-11", "CWE-16"),
]

FRAMEWORKS = {
    "owasp": "OWASP Top 10 (2021)",
    "asvs": "OWASP ASVS 4.0.3",
    "wstg": "OWASP WSTG v4.2",
    "cwe": "CWE (MITRE)",
}


def map_finding(fid, category=""):
    """يرجّع الربط المعياري لنتيجة واحدة."""
    fid = (fid or "").lower()
    for prefix, owasp, asvs, wstg, cwe in RULES:
        if fid.startswith(prefix):
            return {"owasp": {"id": owasp, "name": OWASP.get(owasp, "")},
                    "asvs": asvs, "wstg": wstg, "cwe": cwe}
    fallback = {"headers": "A05", "tls": "A02", "cookies": "A07", "dns": "A05",
                "exposure": "A05", "secrets": "A02", "firebase": "A01",
                "authz": "A01", "active": "A06", "cve": "A06",
                "recon": "A05"}.get(category)
    if fallback:
        return {"owasp": {"id": fallback, "name": OWASP.get(fallback, "")},
                "asvs": "—", "wstg": "—", "cwe": "—"}
    return {"owasp": {"id": "—", "name": "غير مصنّف"}, "asvs": "—", "wstg": "—", "cwe": "—"}


def enrich(findings):
    """يضيف compliance لكل نتيجة (يدعم dict أو Finding)."""
    for f in findings:
        if isinstance(f, dict):
            f["compliance"] = map_finding(f.get("id"), f.get("category", ""))
        else:
            f.compliance = map_finding(f.id, f.category)
    return findings


def summary(findings):
    """ملخص تغطية المعايير: بنود اتلمست، عدد النتائج، وأعلى شدة."""
    def as_dict(f):
        return f if isinstance(f, dict) else f.to_dict()

    items = [as_dict(f) for f in findings]
    out = {}
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for fw, label in FRAMEWORKS.items():
        bucket = {}
        for f in items:
            c = f.get("compliance") or {}
            if fw == "owasp":
                key = (c.get("owasp") or {}).get("id")
                name = (c.get("owasp") or {}).get("name", "")
            else:
                key = c.get(fw)
                name = ""
            if not key or key == "—":
                continue
            b = bucket.setdefault(key, {"id": key, "name": name, "count": 0, "worst": "info"})
            b["count"] += 1
            if order.get(f.get("severity", "info"), 4) < order.get(b["worst"], 4):
                b["worst"] = f.get("severity", "info")
        rows = sorted(bucket.values(), key=lambda x: (order.get(x["worst"], 4), -x["count"]))
        out[fw] = {"framework": label, "controls": rows, "flagged": len(rows)}
    return out
