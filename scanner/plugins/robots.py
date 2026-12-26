"""إضافة تجريبية: بتقرأ robots.txt وبتنبّه لو فيه مسارات حساسة معلنة."""
from ..models import Finding


async def check(ctx):
    r = await ctx.get(ctx.base + "/robots.txt")
    if not r or r.status_code != 200:
        return
    text = r.text[:4000]
    sensitive = [ln.split(":", 1)[1].strip() for ln in text.splitlines()
                 if ln.lower().startswith("disallow:") and any(
                     k in ln.lower() for k in ("admin", "backup", "config", "private", "db", "sql", ".git", "internal"))]
    if sensitive:
        ctx.add(Finding(
            id="robots-sensitive",
            title="robots.txt بيكشف مسارات حساسة",
            severity="low",
            category="exposure",
            description="الملف بيعلن مسارات داخلية ممنوعة على محركات البحث، وأي حد يقدر يقرأها.",
            evidence=", ".join(sensitive[:6]),
            impact="خريطة جاهزة للمسارات اللي المفروض تكون مخفية.",
            exploit="افتح /robots.txt واقرأ الـDisallow، وبعدها جرّب تفتح المسارات دي مباشرة.",
            fix="متحطّش مسارات حساسة في robots.txt، واحميها بالصلاحيات مش بالإخفاء.",
        ))
