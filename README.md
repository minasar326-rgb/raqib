# رَاقِب — منصة عربية لفحص أمان المواقع

منصة بتاخد نطاق (دومين) وتطلع تقرير عربي واضح: كل ثغرة، درجة خطورتها، إزاي تتستغل، وإزاي تتقفل —
مع ربط بدرجات CVSS من NVD واحتمالية الاستغلال الفعلي من EPSS وقائمة CISA KEV.

## اللي بيشتغل في النسخة الأولى (v1)

**فحص سلبي (فوري، بدون أي هجوم):**
- هيدرز الأمان: HSTS، CSP، X-Frame-Options، X-Content-Type-Options، Referrer-Policy، Permissions-Policy، وCORS مفتوح.
- شهادة TLS: صلاحية الشهادة، المُصدر، الإصدار (TLS 1.0/1.1)، والتحويل من HTTP إلى HTTPS.
- الكوكيز: Secure / HttpOnly / SameSite.
- ملفات مكشوفة: `/.git/config`، `/.env`، نسخ احتياطية، `server-status`، `phpinfo`، وسرد المجلدات (Directory listing) — مع مقارنة ضد صفحات 404 الوهمية لتقليل الإنذارات الكاذبة.
- أسرار داخل الجافاسكريبت: مفاتيح Google / AWS / Stripe / GitHub / Slack / SendGrid، مفاتيح خاصة، وأسرار مكتوبة في الكود.
- Firebase: استخراج إعدادات المشروع من الواجهة، ومحاولة قراءة Firestore وRTDB **بدون مصادقة** (القراءة فقط) لبيان إن كانت القواعد مفتوحة.
- DNS: SPF (بما فيها `+all` و`~all`)، DMARC (بما فيها `p=none`)، سجلات A وMX.

**فحص نشط (بعد إثبات ملكية النطاق فقط):**
- محرك [Nuclei](https://github.com/projectdiscovery/nuclei) بتيمبليتس CVE/Exposure/Misconfiguration/Takeover.
- بحدود آمنة: `-rate-limit 20`، `-concurrency 5`، `-timeout 8`، بدون `interactsh`، وبدون تيمبليتس تدميرية.

**التقييم والتقرير:**
- درجة خطر واحدة من 100 (دمج احتمالي، مش مجموع) + ترتيب الثغرات بالأهم.
- ربط كل ثغرة بـ CVE: درجة CVSS من NVD، احتمال EPSS، وهل هي في CISA KEV (وقتها بتتصنّف حرجة تلقائيًا).
- تقرير HTML عربي قابل للتنزيل والطباعة إلى PDF.

## بوابة إثبات الملكية (شرط قانوني)

الفحص النشط **مش بيشتغل** غير لما تثبت إنك مالك النطاق، بواحدة من طريقتين:

1. **ملف تحقق:** حط الملف `https://<domain>/.well-known/raqib-verify.txt` ومحتواه الكود اللي المنصة بتديه لك.
2. **سجل DNS:** أضف سجل `TXT` على `_raqib.<domain>` بنفس الكود.

الكود بيطلع من `GET /api/verify/<host>`. الفحص السلبي بيشتغل على طول لأنه بيقرأ بيانات عامة فقط.
**استخدام المنصة على نطاقات مش ملكك ممنوع**، والمسؤولية على المستخدم.

## التشغيل محليًا

```bash
pip install -r requirements.txt
uvicorn app:app --reload --port 8000
# افتح http://127.0.0.1:8000
```

محرك Nuclei بيتنزّل تلقائيًا من GitHub Releases أول مرة تشغّل فحص نشط.

## الـAPI

| المسار | الوصف |
|---|---|
| `POST /api/scan` `{url, active}` | بدء فحص. `active=true` محتاج تحقق ملكية. |
| `GET /api/scan/{id}` | حالة الفحص والنتائج |
| `GET /api/scan/{id}/report` | تقرير HTML (زوّد `?download=1` للتنزيل) |
| `GET /api/verify/{host}` | كود التحقق وطرق إثبات الملكية |
| `GET /api/health` | فحص صحة الخدمة |

## البنية

```
app.py               # FastAPI + إدارة الفحوصات + بوابة الملكية
scanner/passive.py   # كل الفحوصات السلبية
scanner/active.py    # تكامل Nuclei
scanner/feeds.py     # NVD + EPSS + CISA KEV
scanner/scoring.py→models.py  # درجة الخطورة والترتيب
scanner/report.py    # التقرير العربي HTML
static/index.html    # الواجهة العربية
```

## المصادر العالمية المستخدمة

- **NVD CVE API 2.0** — درجات CVSS والوصف الرسمي.
- **EPSS (FIRST.org)** — احتمال استغلال الثغرة فعليًا خلال 30 يوم.
- **CISA KEV** — الثغرات المعروف استغلالها في الهجمات حقيقيًا.
- **Nuclei Templates** — مجتمع ProjectDiscovery.

## حدود معروفة (v2)

- الزحف المتعدد للصفحات (دلوقتي بيحلل الصفحة الرئيسية وملفات JS المرتبطة بيها).
- ZAP Baseline (لسه مش مربوط).
- فحص مصادَق (تسجيل دخول) — محتاج تعامل خاص مع بيانات الاعتماد.
- PDF بيتعمل من المتصفح (طباعة → حفظ PDF) بدل توليد على السيرفر.

## الترخيص

MIT — للاستخدام التعليمي وفحص الأصول المملوكة لك.

## إضافة فحص جديد (بدون ما تلمس الكود الأساسي)

كل ملف `.py` جوه `scanner/plugins/` بيتحمّل تلقائيًا وقت الفحص. حط دالة `check(ctx)` وبس:

```python
from ..models import Finding

async def check(ctx):
    r = await ctx.get(ctx.base + "/security.txt")
    if not r or r.status_code != 200:
        ctx.add(Finding(
            id="no-security-txt",
            title="مافيش ملف security.txt",
            severity="info",
            category="exposure",
            description="مفيش طريقة معلنة للتواصل الأمني.",
            evidence="GET /.well-known/security.txt → 404",
            impact="الإبلاغ عن الثغرات بيضيع.",
            exploit="-",
            fix="أضف /.well-known/security.txt ببيانات التواصل.",
        ))
```

الـ`ctx` فيه: `client` (httpx)، `base`، `host`، `url`، `resp` (رد الصفحة الرئيسية)، `findings`، ودالة `add()`.
المصنّف (`severity`) بيتحوّل لدرجة الموقع تلقائيًا، والترتيب والتقرير بيتحدّثوا لوحدهم.
