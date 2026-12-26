# ARCHITECTURE — رَاقِب

## المبدأ
Modular Monolith: Control Plane + Scanning Plane + Intelligence Plane، كلهم في تطبيق FastAPI واحد،
والفحص النشط معزول في عملية فرعية (self-hosted) أو مؤجل (serverless).

```
العميل (واجهة عربية RTL)
        │
   FastAPI (api/index.py → app.py)
   ├── Control Plane: /api/verify، /api/scan، /api/scan/{id}/report|json
   ├── Scanning Plane: scanner/passive.py (+ plugins/)، scanner/active.py (Nuclei)
   ├── Intelligence: scanner/feeds.py (NVD/EPSS/KEV)، scanner/risk.py، scanner/ai.py
   └── Evidence: scanner/evidence.py (تنقية + بصمة + ثقة)
```

## تدفق الفحص
1. `POST /api/scan` → تحقق نطاق + rate limit.
2. لو active → تحقق ملكية، وإلا 403.
3. `execute_scan`:
   - فحص سلبي (HTTP/TLS/DNS/ملفات/JS/Firebase) → نتائج خام.
   - إعادة تحقق مستقلة للهيدرز.
   - (اختياري) Nuclei.
   - إثراء NVD/EPSS/KEV.
   - Evidence + Confidence لكل نتيجة.
   - حساب المخاطر (3 أبعاد).
   - AI للنتائج الأعلى (حد أقصى قابل للضبط).
4. النتيجة كاملة ترجع في نفس الطلب (serverless-friendly) + تُخزّن في `/tmp` لو متاح.

## قرارات
- **Serverless أولًا**: Vercel Hobby — مجاني، مفيش نوم، HTTPS جاهز. التكلفة: حد 60 ثانية للطلب → الفحص النشط مش متاح هناك.
- **Self-hosted**: Dockerfile موجود؛ نفس الكود + Nuclei + تخزين محلي.
- **مفيش قاعدة بيانات في v1**: النتائج stateless، والسجل على العميل. v2: PostgreSQL + RLS.

## الأمان
- منع SSRF: رفض localhost/127.x/169.254.x/.local، ومنع تتبع redirects لنطاقات تانية في المستقبل.
- rate limit لكل IP (10/10 دقائق افتراضيًا).
- أسرار عبر env (`RAQIB_SECRET`, `RAQIB_AI_KEY`)، ومفيش أسرار في الكود.
- الأدلة بتتشال منها الأسرار قبل التخزين (regex + تقصير).
- بوابة ملكية إلزامية للفحص النشط.
