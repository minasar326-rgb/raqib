"""فحص الصلاحيات المصدّقة (BOLA / IDOR) بحسابين حقيقيين.

الفكرة: بناخد جلستين لمستخدمين مختلفين على نفس التطبيق (كوكيز أو توكن)،
وبنعيد طلب نفس الكائن بكلا الحسابين. لو الحساب التاني بيرجّع نفس بيانات
الحساب الأول، يبقى فيه كسر تحكم في الوصول (Broken Object Level Authorization).

مفيش تخمين ولا استغلال: كل الطلبات GET على روابط ظاهرة في الصفحة نفسها،
وبنقارن طول الرد ونسبة التشابه — والدليل المعروض بيوصف النتيجة مش محتواها.
"""
import re
from difflib import SequenceMatcher
from urllib.parse import urljoin, urlparse

import httpx

from .models import Finding

UA = "Raqib-Scanner/1.0 (authorized access-control test; +https://github.com/minasar326-rgb/raqib)"
ID_RE = re.compile(r"/(\d{1,9}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$|\?|#)")
HREF_RE = re.compile(r"""href=["']([^"'#]+)["']""", re.I)


def _norm(html_text):
    t = re.sub(r"<script.*?</script>", " ", html_text, flags=re.S | re.I)
    t = re.sub(r"<style.*?</style>", " ", t, flags=re.S | re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    t = re.sub(r"\s+", " ", t)
    return t.strip()


def _sim(a, b):
    a, b = _norm(a)[:4000], _norm(b)[:4000]
    if len(a) < 200 or len(b) < 200:
        return 0.0
    return round(SequenceMatcher(None, a, b).ratio(), 3)


async def candidate_urls(base, session_a, limit=12):
    """روابط فيها معرّف كائن (رقم أو UUID) من الصفحة نفسها."""
    out = []
    try:
        async with httpx.AsyncClient(timeout=12, headers={**session_a, "User-Agent": UA},
                                     follow_redirects=True, verify=False) as c:
            r = await c.get(base)
            for href in HREF_RE.findall(r.text):
                u = urljoin(str(r.url), href)
                if urlparse(u).netloc != urlparse(str(r.url)).netloc:
                    continue
                if ID_RE.search(urlparse(u).path):
                    if u not in out:
                        out.append(u)
    except Exception:
        pass
    return out[:limit]


async def run_authz(base, session_a, session_b, urls=None, max_urls=12, progress=None):
    if not session_a or not session_b:
        return {"ok": False, "error": "محتاج جلستين: حساب أول وحساب تاني (كوكي أو توكن)."}

    async def p(s):
        if progress:
            await progress(s)

    await p("تجميع روابط الكائنات من الصفحة")
    targets = urls or await candidate_urls(base, session_a, max_urls)
    if not targets:
        return {"ok": False, "error": "مالقيتش روابط فيها معرّفات كائنات في الصفحة. "
                                      "مرّر روابط الـAPI بنفسك (مثال: /api/orders/1001)."}

    findings, tested = [], 0
    async with httpx.AsyncClient(timeout=15, follow_redirects=True, verify=False,
                                 headers={"User-Agent": UA}) as c:
        for u in targets[:max_urls]:
            await p(f"اختبار الصلاحيات على {urlparse(u).path[:40]}")
            try:
                ra = await c.get(u, headers=session_a)
                rb = await c.get(u, headers=session_b)
                rn = await c.get(u)
            except Exception:
                continue
            tested += 1
            if ra.status_code != 200:
                continue
            sim_b = _sim(ra.text, rb.text)
            sim_n = _sim(ra.text, rn.text)
            path = urlparse(u).path
            if rb.status_code == 200 and sim_b >= 0.90:
                findings.append(Finding(
                    id=f"authz-bola-{tested}", title="كسر تحكم في الوصول بين المستخدمين (BOLA/IDOR)",
                    severity="critical", category="authz",
                    description="الحساب التاني قدر يقرأ نفس الكائن اللي بيخص الحساب الأول من غير أي إذن.",
                    evidence=f"GET {path} → الحساب الأول: 200 ({len(ra.text)} حرف) · الحساب التاني: "
                             f"200 ({len(rb.text)} حرف) · تطابق المحتوى {int(sim_b*100)}%",
                    impact="أي مستخدم مسجّل يقدر يقرأ بيانات مستخدمين تانيين بتغيير المعرّف في الرابط — "
                           "ده أخطر نوع وصول غير مصرّح في تطبيقات الـAPI.",
                    exploit="بتسجّل دخول بحسابين، وتاخد معرّف كائن من حسابك، وتستخدمه من الحساب التاني.",
                    fix="اتأكد من الملكية على السيرفر لكل طلب: الكائن لازم يكون تابع للمستخدم الحالي "
                        "(WHERE owner_id = current_user)، واستخدم معرّفات عشوائية (UUID) بدل الأرقام المتسلسلة.",
                    refs=["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
                          "https://cwe.mitre.org/data/definitions/639.html"]))
            elif rn.status_code == 200 and sim_n >= 0.90:
                findings.append(Finding(
                    id=f"authz-noauth-{tested}", title="كائن متاح بدون تسجيل دخول",
                    severity="high", category="authz",
                    description="الرابط بيرجّع نفس المحتوى حتى بدون أي جلسة — يعني مفيش تحقق مصادقة أصلًا.",
                    evidence=f"GET {path} → بدون جلسة: 200 ({len(rn.text)} حرف) · "
                             f"بالجلسة: 200 ({len(ra.text)} حرف) · تطابق {int(sim_n*100)}%",
                    impact="أي حد على الإنترنت يقدر يقرأ البيانات دي بمجرد معرفة الرابط.",
                    exploit="افتح الرابط في نافذة خاصة من غير تسجيل دخول.",
                    fix="أضف تحقق مصادقة على المسار ده، واتأكد إن الـAPI مش بيعتمد على إخفاء الرابط.",
                    refs=["https://cwe.mitre.org/data/definitions/862.html"]))

    return {"ok": True, "tested": tested, "targets": targets, "findings": findings}
