# SRS — المتطلبات الوظيفية وغير الوظيفية

## FR-1 التحقق من الملكية
- `GET /api/verify/{host}` يرجّع كود التحقق (HMAC-SHA256 بسرّ المنصة).
- يتحقق عبر `https://<host>/.well-known/raqib-verify.txt` أو سجل TXT على `_raqib.<host>`.
- الفحص النشط يرفض بـ403 لو التحقق فشل.

## FR-2 محركات الفحص
- Web (سلبي): هيدرز أمان، TLS، كوكيز، ملفات مكشوفة، سرد مجلدات، أسرار JS، Firebase، DNS/SPF/DMARC.
- Web (نشط): Nuclei بتيمبليتس cve/exposure/misconfig/takeover، بحدود `rate-limit 20`, `concurrency 5`, بدون interactsh.
- إضافات: أي ملف في `scanner/plugins/` بيتحمّل تلقائيًا.

## FR-3 المخاطر
- لكل نتيجة: severity, exploitability, business_impact, confidence → score 0-100 + تفكيك.
- لدرجة الموقع: دمج احتمالي `1 - ∏(1 - r_i/100)`.

## FR-4 الأدلة والثقة
- كل نتيجة: request, response_excerpt (منقّح), detected_at, test, rule_version, content_hash, confidence.
- مرحلة إعادة تحقق مستقلة للهيدرز.

## FR-5 الذكاء الاصطناعي
- مزوّد قابل للتبديل: OpenAI-compatible (Gemini/Groq/OpenRouter) → HF → محرك معرفة.
- سلسلة موديلات + سلسلة مفاتيح احتياطية.
- ممنوع أن يقرر الـAI أن ثغرة "مؤكدة"؛ وممنوع اختراع مراجع.

## FR-6 التقارير
- HTML تفاعلي، JSON للتصدير، طباعة PDF من المتصفح.
- كل تقرير يوضح: النطاق، التاريخ، الأدوات وإصداراتها، والاختبارات اللي ما اتعملتش.

## NFR
| المعيار | الهدف |
|---|---|
| زمن الفحص السلبي | ≤ 20 ثانية |
| توفر | serverless (Vercel) — مفيش توقف |
| أمان المنصة | SSRF guards (منع localhost/metadata)، rate limit لكل IP، أسرار في env مش في الكود |
| خصوصية | مفيش تخزين لأسرار العميل؛ الأدلة منقّحة |
| قابلية التوسع | Modular Monolith + plugins |
| قابلية التفسير | كل رقم في التقرير له معادلة مكتوبة |
