"""قائمة المتابعة والفحص المجدول لكل منظمة.

كل أصل متتابع ليه جدول فحص (كل ٦ ساعات / يومي / أسبوعي) وقنوات تنبيه.
الفحص المجدول بيشتغل من GitHub Actions اللي بينادي /api/cron/run،
والـAPI بيحدد الأصول المستحقة حسب آخر فحص لكل أصل.
"""
import secrets, time

from . import docs

PATH = "watchlist.json"
SCHEDULES = {"6h": 21600, "daily": 86400, "weekly": 604800}
SCHEDULE_AR = {"6h": "كل ٦ ساعات", "daily": "يومي", "weekly": "أسبوعي"}


def _now():
    return int(time.time())


async def _items():
    d = await docs.load(PATH, {"items": []})
    return d.get("items", [])


def _decorate(it, now=None):
    now = now or _now()
    iv = SCHEDULES.get(it.get("schedule", "daily"), 86400)
    nxt = (it.get("last_scan") or it.get("added") or now) + iv
    it["interval_seconds"] = iv
    it["schedule_ar"] = SCHEDULE_AR.get(it.get("schedule", "daily"), it.get("schedule"))
    it["next_scan_at"] = nxt
    it["due"] = bool(not it.get("paused") and now >= nxt)
    it["due_in_hours"] = round((nxt - now) / 3600, 1)
    return it


async def list_for(org_id):
    return [_decorate(dict(i)) for i in await _items() if i.get("org") == org_id]


async def all_items():
    return [_decorate(dict(i)) for i in await _items()]


async def due(now=None):
    return [i for i in await all_items() if i["due"]]


async def upsert(org_id, host, url, criticality="high", exposure="public",
                 schedule="daily", alerts=None, added_by=None):
    if schedule not in SCHEDULES:
        return None, "جدول الفحص غير معروف (6h / daily / weekly)"
    item = {
        "id": "wl_" + secrets.token_hex(5), "org": org_id, "host": host, "url": url,
        "criticality": criticality, "exposure": exposure, "schedule": schedule,
        "alerts": alerts or {}, "added": _now(), "added_by": added_by,
        "last_scan": None, "last_risk": None, "last_grade": None, "paused": False,
    }

    def apply(d):
        items = d.setdefault("items", [])
        for i in items:
            if i.get("org") == org_id and i.get("host") == host:
                i.update({"url": url, "schedule": schedule, "criticality": criticality,
                          "exposure": exposure, "alerts": alerts or {}, "paused": False})
                return d
        items.append(item)
        return d

    ok = await docs.mutate(PATH, apply, f"watch {host}")
    return (_decorate(dict(item)) if ok else None), (None if ok else "تعذّر الحفظ")


async def update(org_id, host, **fields):
    def apply(d):
        for i in d.get("items", []):
            if i.get("org") == org_id and i.get("host") == host:
                for k in ("schedule", "paused", "alerts", "criticality", "exposure"):
                    if k in fields and fields[k] is not None:
                        i[k] = fields[k]
        return d

    await docs.mutate(PATH, apply, f"update watch {host}")
    return await list_for(org_id)


async def remove(org_id, host):
    def apply(d):
        d["items"] = [i for i in d.get("items", [])
                      if not (i.get("org") == org_id and i.get("host") == host)]
        return d

    await docs.mutate(PATH, apply, f"unwatch {host}")
    return await list_for(org_id)


async def touch(org_id, host, scan):
    def apply(d):
        for i in d.get("items", []):
            if i.get("org") == org_id and i.get("host") == host:
                i["last_scan"] = int(scan.get("created") or _now())
                i["last_risk"] = (scan.get("score") or {}).get("risk")
                i["last_grade"] = (scan.get("score") or {}).get("grade")
        return d

    await docs.mutate(PATH, apply, f"scan {host}")
