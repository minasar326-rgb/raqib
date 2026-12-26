"""تكاملات: Slack، GitHub Issues، Jira، Webhook عام، وSARIF لخطوط الـCI.

الإعداد بيتحفظ لكل منظمة. الإرسال بيحصل بعد الفحص (أو من الفحص المجدول)
وبيرجّع نتيجة كل قناة، والفشل في قناة مش بيوقف الفحص.
"""
import base64, json, os, secrets, time

import httpx

from . import docs

PATH = "integrations.json"
KINDS = {
    "slack": "Slack (Incoming Webhook)",
    "github": "GitHub Issues",
    "jira": "Jira Cloud",
    "webhook": "Webhook عام (JSON)",
    "teams": "Microsoft Teams",
}
GH_TOKEN = os.environ.get("RAQIB_GH_TOKEN", "")


def _now():
    return int(time.time())


async def _items():
    d = await docs.load(PATH, {"items": []})
    return d.get("items", [])


async def list_for(org_id):
    out = []
    for i in await _items():
        if i.get("org") != org_id:
            continue
        cfg = dict(i.get("config") or {})
        for k in list(cfg):
            if any(s in k.lower() for s in ("token", "secret", "password", "key")):
                cfg[k] = "••••"
        out.append({"id": i["id"], "kind": i["kind"], "kind_ar": KINDS.get(i["kind"], i["kind"]),
                    "name": i.get("name") or KINDS.get(i["kind"], i["kind"]),
                    "config": cfg, "created": i.get("created"), "last_sent": i.get("last_sent"),
                    "last_status": i.get("last_status")})
    return out


async def upsert(org_id, kind, config, name=None):
    if kind not in KINDS:
        return None, "نوع التكامل غير معروف"
    if not isinstance(config, dict) or not config:
        return None, "إعدادات التكامل مطلوبة"
    item = {"id": "int_" + secrets.token_hex(5), "org": org_id, "kind": kind,
            "config": config, "name": name or KINDS[kind], "created": _now()}

    def apply(d):
        d.setdefault("items", []).append(item)
        return d

    ok = await docs.mutate(PATH, apply, f"integration {kind}")
    return (item if ok else None), (None if ok else "تعذّر الحفظ")


async def remove(org_id, iid):
    def apply(d):
        d["items"] = [i for i in d.get("items", [])
                      if not (i.get("org") == org_id and i.get("id") == iid)]
        return d

    await docs.mutate(PATH, apply, "remove integration")
    return await list_for(org_id)


def _summary(scan):
    score = scan.get("score") or {}
    counts = score.get("counts") or {}
    link = (os.environ.get("RAQIB_PUBLIC_URL", "") or "") + f"/api/scan/{scan.get('id')}/report"
    return score.get("risk"), score.get("grade"), counts, link


async def _send_slack(cfg, scan, event):
    risk, grade, counts, link = _summary(scan)
    text = (f"*رَاقِب — {event}*\nالأصل: `{scan.get('host')}`\n"
            f"درجة الخطر: *{risk}/100* ({grade})\n"
            f"حرجة: {counts.get('critical',0)} · عالية: {counts.get('high',0)} · "
            f"متوسطة: {counts.get('medium',0)}\n<{link}|التقرير>")
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.post(cfg.get("webhook_url", ""), json={"text": text})
        return r.status_code < 400, r.status_code


async def _send_teams(cfg, scan, event):
    risk, grade, counts, link = _summary(scan)
    card = {"@type": "MessageCard", "@context": "http://schema.org/extensions",
            "summary": f"Raqib {event}", "themeColor": "B42318",
            "title": f"رَاقِب — {event} على {scan.get('host')}",
            "text": f"درجة الخطر **{risk}/100** ({grade}) — حرجة {counts.get('critical',0)}، "
                    f"عالية {counts.get('high',0)}",
            "potentialAction": [{"@type": "OpenUri", "name": "التقرير",
                                 "targets": [{"os": "default", "uri": link}]}]}
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.post(cfg.get("webhook_url", ""), json=card)
        return r.status_code < 400, r.status_code


async def _send_github(cfg, scan, event):
    repo = cfg.get("repo", "")
    token = cfg.get("token") or GH_TOKEN
    if not repo or not token:
        return False, "محتاج repo و token"
    risk, grade, counts, link = _summary(scan)
    body = (f"**الأصل:** `{scan.get('host')}`\n\n**درجة الخطر:** {risk}/100 ({grade})\n\n"
            f"| الشدة | العدد |\n|---|---|\n| حرجة | {counts.get('critical',0)} |\n"
            f"| عالية | {counts.get('high',0)} |\n| متوسطة | {counts.get('medium',0)} |\n\n"
            f"[التقرير الكامل]({link})\n\n_تم إنشاء التذكرة تلقائيًا بواسطة رَاقِب._")
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(f"https://api.github.com/repos/{repo}/issues",
                         headers={"Authorization": f"Bearer {token}",
                                  "Accept": "application/vnd.github+json"},
                         json={"title": f"[رَاقِب] {event} — {scan.get('host')} ({grade})",
                               "body": body, "labels": ["security", "raqib"]})
        return r.status_code in (200, 201), r.status_code


async def _send_jira(cfg, scan, event):
    base = (cfg.get("base_url") or "").rstrip("/")
    email, token = cfg.get("email", ""), cfg.get("token", "")
    key = cfg.get("project_key", "")
    if not (base and email and token and key):
        return False, "محتاج base_url و email و token و project_key"
    risk, grade, counts, link = _summary(scan)
    desc = (f"الأصل: {scan.get('host')}\nدرجة الخطر: {risk}/100 ({grade})\n"
            f"حرجة: {counts.get('critical',0)} · عالية: {counts.get('high',0)}\nالتقرير: {link}")
    auth = base64.b64encode(f"{email}:{token}".encode()).decode()
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(f"{base}/rest/api/2/issue",
                         headers={"Authorization": f"Basic {auth}", "Accept": "application/json"},
                         json={"fields": {"project": {"key": key},
                                          "summary": f"[رَاقِب] {event} — {scan.get('host')}",
                                          "description": desc,
                                          "issuetype": {"name": cfg.get("issue_type", "Task")}}})
        return r.status_code in (200, 201), r.status_code


async def _send_webhook(cfg, scan, event):
    url = cfg.get("url", "")
    if not url.startswith("https://"):
        return False, "الرابط لازم يبدأ بـhttps://"
    payload = {"event": event, "host": scan.get("host"), "scan_id": scan.get("id"),
               "risk": (scan.get("score") or {}).get("risk"),
               "grade": (scan.get("score") or {}).get("grade"),
               "counts": (scan.get("score") or {}).get("counts"),
               "change": scan.get("change"), "findings": len(scan.get("findings") or [])}
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.post(url, json=payload)
        return r.status_code < 400, r.status_code


SENDERS = {"slack": _send_slack, "teams": _send_teams, "github": _send_github,
           "jira": _send_jira, "webhook": _send_webhook}


async def deliver(org_id, scan, event="فحص مكتمل"):
    """بيبعت لكل قنوات المنظمة. بيرجّع تقرير بكل قناة."""
    items = [i for i in await _items() if i.get("org") == org_id]
    results = []
    for i in items:
        fn = SENDERS.get(i["kind"])
        if not fn:
            continue
        try:
            ok, code = await fn(i.get("config") or {}, scan, event)
        except Exception as e:
            ok, code = False, str(e)[:80]
        results.append({"id": i["id"], "kind": i["kind"], "ok": ok, "detail": code})
        await _mark(i["id"], ok)
    return results


async def _mark(iid, ok):
    def apply(d):
        for i in d.get("items", []):
            if i.get("id") == iid:
                i["last_sent"] = _now()
                i["last_status"] = "ok" if ok else "failed"
        return d
    await docs.mutate(PATH, apply, "mark integration")


def sarif(scan):
    """SARIF 2.1.0 — عشان أي خط CI يقرأ النتائج ويعمل gate."""
    rules, results = [], []
    for f in scan.get("findings") or []:
        rules.append({
            "id": f["id"],
            "name": f["id"],
            "shortDescription": {"text": f.get("title", "")},
            "fullDescription": {"text": (f.get("description") or f.get("title") or "")[:900]},
            "help": {"text": f.get("fix") or ""},
            "properties": {"severity": f.get("severity"),
                           "compliance": f.get("compliance") or {},
                           "security-severity": str(f.get("cvss") or "")},
        })
        results.append({
            "ruleId": f["id"],
            "level": {"critical": "error", "high": "error", "medium": "warning",
                      "low": "note", "info": "note"}.get(f.get("severity"), "warning"),
            "message": {"text": f.get("title", "") + " — " + (f.get("evidence") or "")[:300]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": scan.get("url", "")}}}],
            "properties": {"confidence": f.get("confidence"), "risk": (f.get("risk") or {}).get("score")},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Raqib", "informationUri": "https://raqib-phi.vercel.app",
                                          "version": (scan.get("engine") or {}).get("engine_version", "2.0"),
                                          "rules": rules}},
                      "results": results,
                      "invocations": [{"executionSuccessful": True}]}]}
