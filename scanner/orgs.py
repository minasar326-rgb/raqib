"""منظمات متعددة المستأجرين + صلاحيات حسب الدور (RBAC).

كل مستخدم بيلتزم بمنظمة واحدة (منظمة شخصية بتتعمل تلقائيًا عند أول استخدام)،
والمنظمة فيها أعضاء بأدوار. كل نقطة API بتحتاج صلاحية، والصلاحية بتتحسب من
دور العضو في منظمته.
"""
import secrets, time

from . import docs

PATH = "orgs.json"
ROLES = ["owner", "admin", "analyst", "developer", "viewer"]
ROLE_AR = {"owner": "مالك", "admin": "مدير", "analyst": "محلل أمني",
           "developer": "مطوّر", "viewer": "مشاهد"}
ROLE_DESC = {
    "owner": "كل حاجة، وإدارة المنظمة والأعضاء والحذف",
    "admin": "إدارة الأعضاء والتكاملات وقائمة المتابعة والفحوصات",
    "analyst": "تشغيل كل أنواع الفحص، إثبات الملكية، الاستثناءات، التقارير",
    "developer": "تشغيل الفحص السلبي وإدارة الأصول والاستثناءات",
    "viewer": "قراءة النتائج والتقارير فقط",
}
ALL = set(ROLES)
PERMS = {
    "org:read": ALL,
    "org:manage": {"owner", "admin"},
    "org:delete": {"owner"},
    "member:manage": {"owner", "admin"},
    "scan:run": {"owner", "admin", "analyst", "developer"},
    "scan:active": {"owner", "admin", "analyst"},
    "scan:authz": {"owner", "admin", "analyst"},
    "asset:manage": {"owner", "admin", "analyst", "developer"},
    "asset:verify": {"owner", "admin", "analyst"},
    "exception:manage": {"owner", "admin", "analyst", "developer"},
    "watchlist:manage": {"owner", "admin", "analyst"},
    "report:read": ALL,
    "integration:manage": {"owner", "admin"},
}
PERM_AR = {
    "org:read": "قراءة بيانات المنظمة",
    "org:manage": "إدارة إعدادات المنظمة",
    "org:delete": "حذف المنظمة",
    "member:manage": "إدارة الأعضاء والأدوار",
    "scan:run": "تشغيل فحص سلبي",
    "scan:active": "تشغيل الفحص النشط (Nuclei)",
    "scan:authz": "فحص الصلاحيات بين حسابين (BOLA/IDOR)",
    "asset:manage": "إدارة الأصول وقائمة المتابعة",
    "asset:verify": "إثبات ملكية النطاق",
    "exception:manage": "إدارة الاستثناءات (مخاطرة مقبولة)",
    "watchlist:manage": "إدارة الفحص المجدول والتنبيهات",
    "report:read": "قراءة التقارير",
    "integration:manage": "إدارة التكاملات (Slack/GitHub/Jira/CI)",
}
MAX_MEMBERS = 15


def allowed(role, perm):
    return role in PERMS.get(perm, set())


def perms_for(role):
    return sorted([p for p, roles in PERMS.items() if role in roles])


def _now():
    return int(time.time())


async def _doc():
    return await docs.load(PATH, {"orgs": {}, "membership": {}})


def _new_org(name, owner_uid, owner_email):
    return {
        "id": "org_" + secrets.token_hex(6),
        "name": name,
        "created": _now(),
        "owner": owner_uid,
        "members": {owner_uid: {"role": "owner", "email": owner_email, "joined": _now()}},
    }


async def ensure(uid, email):
    """يرجّع منظمة المستخدم، وينشئ منظمة شخصية لو مش موجودة."""
    doc = await _doc()
    oid = doc.get("membership", {}).get(uid)
    org = doc.get("orgs", {}).get(oid) if oid else None
    if org and uid in org.get("members", {}):
        return org

    def apply(d):
        d.setdefault("orgs", {})
        d.setdefault("membership", {})
        existing = d["membership"].get(uid)
        if existing and existing in d["orgs"] and uid in d["orgs"][existing]["members"]:
            return d
        org = _new_org("منظمة " + (email.split("@")[0] if email else "شخصية"), uid, email)
        d["orgs"][org["id"]] = org
        d["membership"][uid] = org["id"]
        return d

    doc = await docs.mutate(PATH, apply, f"org for {email or uid}")
    oid = (doc or {}).get("membership", {}).get(uid)
    return ((doc or {}).get("orgs", {}) or {}).get(oid)


async def get(oid):
    doc = await _doc()
    return doc.get("orgs", {}).get(oid)


async def role_of(org, uid):
    m = (org or {}).get("members", {}).get(uid)
    return (m or {}).get("role")


async def rename(oid, name):
    def apply(d):
        if oid in d.get("orgs", {}):
            d["orgs"][oid]["name"] = name.strip()[:60]
        return d
    await docs.mutate(PATH, apply, "rename org")
    return await get(oid)


async def add_member(oid, uid, email, role):
    if role not in ROLES:
        return None, "دور غير معروف"
    err = {"v": None}

    def apply(d):
        org = d.get("orgs", {}).get(oid)
        if not org:
            err["v"] = "المنظمة مش موجودة"
            return d
        if len(org["members"]) >= MAX_MEMBERS:
            err["v"] = f"الحد الأقصى {MAX_MEMBERS} عضو في المنظمة"
            return d
        if uid in org["members"]:
            org["members"][uid]["role"] = role
        else:
            org["members"][uid] = {"role": role, "email": email, "joined": _now()}
        d.setdefault("membership", {})[uid] = oid
        return d

    doc = await docs.mutate(PATH, apply, f"add {email}")
    if err["v"]:
        return None, err["v"]
    return ((doc or {}).get("orgs", {}) or {}).get(oid), None


async def set_role(oid, uid, role):
    if role not in ROLES:
        return None, "دور غير معروف"

    def apply(d):
        org = d.get("orgs", {}).get(oid)
        if not org or uid not in org["members"]:
            return d
        if org["owner"] == uid and role != "owner":
            return d
        org["members"][uid]["role"] = role
        return d

    doc = await docs.mutate(PATH, apply, "set role")
    return ((doc or {}).get("orgs", {}) or {}).get(oid), None


async def remove_member(oid, uid):
    err = {"v": None}

    def apply(d):
        org = d.get("orgs", {}).get(oid)
        if not org:
            err["v"] = "المنظمة مش موجودة"
            return d
        if org["owner"] == uid:
            err["v"] = "مينفعش تشيل مالك المنظمة"
            return d
        org["members"].pop(uid, None)
        d.get("membership", {}).pop(uid, None)
        return d

    doc = await docs.mutate(PATH, apply, "remove member")
    if err["v"]:
        return None, err["v"]
    return ((doc or {}).get("orgs", {}) or {}).get(oid), None


async def public(org):
    if not org:
        return None
    return {
        "id": org["id"], "name": org.get("name"), "created": org.get("created"),
        "owner": org.get("owner"),
        "members": [
            {"uid": uid, "email": m.get("email"), "role": m.get("role"),
             "role_ar": ROLE_AR.get(m.get("role"), m.get("role")), "joined": m.get("joined")}
            for uid, m in (org.get("members") or {}).items()
        ],
        "roles": [{"id": r, "ar": ROLE_AR[r], "desc": ROLE_DESC[r], "perms": perms_for(r)} for r in ROLES],
    }
