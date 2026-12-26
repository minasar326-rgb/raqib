"""إدارة الاستثناءات: «مخاطرة مقبولة» بمدة صلاحية وسبب موثّق.

الاستثناء بيخص نتيجة معيّنة على أصل معيّن داخل منظمة. طول ما هو ساري:
النتيجة بتتعرض كـ«مخاطرة مقبولة» وبتتستثنى من درجة خطر الموقع، وبتفضل ظاهرة
في التقرير مع السبب والمسؤول وتاريخ الانتهاء. بعد الانتهاء بترجع تلقائيًا.
"""
import secrets, time

from . import docs

PATH = "exceptions.json"
MAX_DAYS = 365


def _now():
    return int(time.time())


async def _items():
    d = await docs.load(PATH, {"items": []})
    return d.get("items", [])


def _state(e, now=None):
    now = now or _now()
    e["expires_in_days"] = max(0, int((e.get("expires_at", 0) - now) // 86400))
    e["active"] = bool(e.get("expires_at", 0) > now and not e.get("revoked"))
    if e.get("revoked"):
        e["state"] = "revoked"
    elif e["active"]:
        e["state"] = "active"
    else:
        e["state"] = "expired"
    return e


async def list_for(org_id, host=None):
    items = [e for e in await _items() if e.get("org") == org_id]
    if host:
        items = [e for e in items if e.get("host") == host]
    return [_state(dict(e)) for e in sorted(items, key=lambda x: x.get("created", 0), reverse=True)]


async def active_map(org_id, host):
    """{finding_id: exception} للسارية فقط."""
    if not org_id:
        return {}
    out = {}
    for e in await _items():
        if e.get("org") == org_id and e.get("host") == host and _state(dict(e))["active"]:
            out[e["finding_id"]] = _state(dict(e))
    return out


async def add(org_id, host, finding_id, title, severity, reason, days, created_by, accept_by=None):
    reason = (reason or "").strip()
    if len(reason) < 10:
        return None, "اكتب سبب قبول المخاطرة (١٠ حروف على الأقل) — مطلوب للمراجعة الأمنية"
    try:
        days = int(days)
    except Exception:
        days = 30
    days = max(1, min(MAX_DAYS, days))
    item = {
        "id": "exc_" + secrets.token_hex(5),
        "org": org_id, "host": host, "finding_id": finding_id,
        "title": (title or "")[:200], "severity": severity,
        "reason": reason[:600], "created_by": created_by,
        "approved_by": accept_by or created_by,
        "created": _now(), "expires_at": _now() + days * 86400,
        "revoked": False,
    }

    def apply(d):
        d.setdefault("items", []).append(item)
        return d

    ok = await docs.mutate(PATH, apply, f"exception {finding_id} on {host}")
    return (_state(dict(item)) if ok else None), (None if ok else "تعذّر الحفظ")


async def revoke(org_id, exc_id):
    err = {"v": None}

    def apply(d):
        for e in d.get("items", []):
            if e.get("id") == exc_id and e.get("org") == org_id:
                e["revoked"] = True
                e["revoked_at"] = _now()
                return d
        err["v"] = "الاستثناء مش موجود"
        return d

    ok = await docs.mutate(PATH, apply, "revoke exception")
    if err["v"] or not ok:
        return None, err["v"] or "تعذّر الحفظ"
    return await list_for(org_id), None


async def apply_to(findings, org_id, host):
    """يعلّم النتائج اللي عليها استثناء ساري. يرجّع (عدد، خريطة)."""
    amap = await active_map(org_id, host)
    n = 0
    for f in findings:
        e = amap.get(f.id)
        if e:
            f.status = "accepted_risk"
            f.exception = {"id": e["id"], "reason": e.get("reason"),
                           "expires_at": e.get("expires_at"),
                           "expires_in_days": e.get("expires_in_days"),
                           "approved_by": e.get("approved_by")}
            n += 1
    return n, amap
