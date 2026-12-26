"""تغذية من مصادر عالمية: NVD (CVSS) + EPSS + CISA KEV."""
import asyncio, json, time
import httpx

UA = {"User-Agent": "Raqib-Scanner/1.0"}
_cache = {"kev": None, "kev_at": 0.0, "cve": {}, "epss": {}}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"


async def kev_set(client):
    """قائمة CISA KEV: الثغرات المعروف إنها مستغلة فعليًا."""
    if _cache["kev"] is not None and time.time() - _cache["kev_at"] < 6 * 3600:
        return _cache["kev"]
    try:
        r = await client.get(KEV_URL, timeout=30)
        data = r.json()
        s = {v["cveID"] for v in data.get("vulnerabilities", [])}
        _cache["kev"] = s
        _cache["kev_at"] = time.time()
        return s
    except Exception:
        return _cache["kev"] or set()


async def epss_map(client, cves):
    todo = [c for c in cves if c not in _cache["epss"]]
    for i in range(0, len(todo), 100):
        chunk = todo[i:i + 100]
        try:
            r = await client.get(EPSS_URL, params={"cve": ",".join(chunk)}, timeout=25)
            for row in r.json().get("data", []):
                _cache["epss"][row["cve"]] = float(row.get("epss", 0))
        except Exception:
            pass
    return {c: _cache["epss"].get(c) for c in cves}


async def nvd_cve(client, cve_id):
    if cve_id in _cache["cve"]:
        return _cache["cve"][cve_id]
    try:
        r = await client.get(NVD_URL, params={"cveId": cve_id}, timeout=25, headers=UA)
        items = r.json().get("vulnerabilities", [])
        if not items:
            return None
        c = items[0]["cve"]
        metrics = c.get("metrics", {})
        score = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                score = metrics[key][0]["cvssData"].get("baseScore")
                break
        out = {
            "id": cve_id,
            "score": score,
            "summary": (c.get("descriptions", [{}])[0].get("value") or "")[:600],
            "published": c.get("published", ""),
        }
        _cache["cve"][cve_id] = out
        return out
    except Exception:
        return None


def cvss_to_severity(score):
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


async def enrich(findings):
    """بيضيف CVSS/EPSS/KEV لكل ثغرة عندها CVE، ويرفع شدتها لو في KEV."""
    cves = sorted({f.cve for f in findings if getattr(f, "cve", None)})
    if not cves:
        return
    async with httpx.AsyncClient(headers=UA, timeout=30) as client:
        kev = await kev_set(client)
        epss = await epss_map(client, cves)
        for cve in cves:
            info = await nvd_cve(client, cve)
            for f in findings:
                if f.cve != cve:
                    continue
                if info and info.get("score") is not None:
                    f.cvss = info["score"]
                    sev = cvss_to_severity(info["score"])
                    if sev:
                        f.severity = sev
                    if not f.description and info.get("summary"):
                        f.description = info["summary"]
                f.epss = epss.get(cve)
                f.in_kev = cve in kev
                if f.in_kev:
                    f.severity = "critical"
                    f.impact = (f.impact + " | " if f.impact else "") + "الثغرة دي في قائمة CISA KEV: مستغلة فعليًا في الهجمات."
