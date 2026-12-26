"""طبقة الذكاء الاصطناعي — شرح عربي لكل ثغرة مع مصادر، ومن غير اختراع.

المزود قابل للتبديل (Provider-independent):
- Hugging Face Inference (مجاني بالحصة) لو RAQIB_HF_TOKEN موجود.
- أي API متوافق مع OpenAI لو RAQIB_AI_BASE + RAQIB_AI_KEY موجودين.
- وإلا: محرك قواعد (Expert System) بيبني الشرح من قاعدة معرفة موثقة جوه المنصة.
كل رد بيتعلّم بمصدره (ai_provider) عشان يبان للمستخدم إيه اللي جه من موديل وإيه اللي جه من قاعدة معرفة.
"""
import json, os
import httpx

HF_TOKEN = os.environ.get("RAQIB_HF_TOKEN", "")
HF_MODEL = os.environ.get("RAQIB_HF_MODEL", "Qwen/Qwen2.5-7B-Instruct")
AI_BASE = os.environ.get("RAQIB_AI_BASE", "")
AI_KEYS = [k.strip() for k in (os.environ.get("RAQIB_AI_KEY", "") + "," + os.environ.get("RAQIB_AI_KEY_2", "")).split(",") if k.strip()]
AI_KEY = AI_KEYS[0] if AI_KEYS else ""

SYSTEM = (
    "أنت مساعد أمن معلومات. بتشرح الثغرات بالعربي المصري المبسط للمطورين. "
    "قواعد صارمة: ما تخترعش معلومة، ولو الدليل مش كفاية قول «البيانات المتاحة مش كافية لتأكيد دي». "
    "ممنوع تعطي تعليمات هجومية جاهزة للتنفيذ؛ اشرح السيناريو بشكل مفاهيمي فقط. "
    "المخرجات JSON بالحقول: explanation, impact, exploit_concept, fix, fix_check, references"
)


def _kb_fix(f):
    """قاعدة معرفة داخلية: شرح وحل لكل نوع فحص (بدون موديل)."""
    return {
        "explanation": f.description or f.title,
        "impact": f.impact or "",
        "exploit_concept": f.exploit or "",
        "fix": f.fix or "",
        "fix_check": _check_for(f.id),
        "references": f.refs or [],
    }


def _check_for(fid: str) -> str:
    m = {
        "header-strict-transport-security": "أعد الفحص وتأكد إن الهيدر ظاهر: curl -sI https://<domain> | grep -i strict-transport",
        "header-content-security-policy": "افتح أدوات المتصفح → Network → Response Headers وتأكد من وجود Content-Security-Policy.",
        "header-x-frame-options": "curl -sI https://<domain> | grep -i x-frame-options",
        "header-x-content-type-options": "curl -sI https://<domain> | grep -i x-content-type-options",
        "header-referrer-policy": "curl -sI https://<domain> | grep -i referrer-policy",
        "tls-expired": "افحص الشهادة: openssl s_client -connect <domain>:443 -servername <domain> | openssl x509 -noout -dates",
        "tls-expiring": "نفس الأمر السابق، وتأكد إن التجديد التلقائي شغال.",
        "dns-no-spf": "استعلم: dig TXT <domain> +short",
        "dns-no-dmarc": "استعلم: dig TXT _dmarc.<domain> +short",
    }
    return m.get(fid, "أعد تشغيل الفحص على نفس النقطة وتأكد إن النتيجة اختفت.")


async def _hf_chat(prompt: str):
    if not HF_TOKEN:
        return None
    url = "https://router.huggingface.co/v1/chat/completions"
    body = {
        "model": HF_MODEL,
        "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
        "max_tokens": 700, "temperature": 0.2,
    }
    try:
        async with httpx.AsyncClient(timeout=45) as c:
            r = await c.post(url, headers={"Authorization": f"Bearer {HF_TOKEN}"}, json=body)
            if r.status_code != 200:
                return None
            txt = r.json()["choices"][0]["message"]["content"]
            return txt
    except Exception:
        return None


MODEL_CHAIN = [m.strip() for m in os.environ.get(
    "RAQIB_AI_MODELS",
    os.environ.get("RAQIB_AI_MODEL", "gemini-3.5-flash-lite") + ",gemini-flash-lite-latest,gemini-3-flash-preview"
).split(",") if m.strip()]


async def _openai_chat(prompt: str):
    """مزوّد متوافق مع OpenAI (Gemini / Groq / OpenRouter / أي بديل)."""
    if not (AI_BASE and AI_KEYS):
        return None
    last = None
    for key in AI_KEYS:
          for model in MODEL_CHAIN:
            try:
                async with httpx.AsyncClient(timeout=45) as c:
                    r = await c.post(f"{AI_BASE.rstrip('/')}/chat/completions",
                                     headers={"Authorization": f"Bearer {key}"},
                                     json={"model": model,
                                           "messages": [{"role": "system", "content": SYSTEM},
                                                        {"role": "user", "content": prompt}],
                                           "temperature": 0.2, "max_tokens": 900})
                    if r.status_code == 200:
                        txt = r.json()["choices"][0]["message"]["content"]
                        globals()["_USED_MODEL"] = model
                        return txt
                    last = f"{model}:{r.status_code}"
            except Exception as e:
                last = f"{model}:{type(e).__name__}"
    globals()["_LAST_ERR"] = last
    return None


def _parse_json(txt):
    if not txt:
        return None
    s = txt.strip()
    if "```" in s:
        s = s.split("```")[1]
        s = s.replace("json", "", 1).strip()
    a, b = s.find("{"), s.rfind("}")
    if a < 0 or b < 0:
        return None
    try:
        return json.loads(s[a:b + 1])
    except Exception:
        return None


async def explain(f, meta=None):
    """يرجع شرح منظم للثغرة + مصدر الشرح."""
    base = _kb_fix(f)
    prompt = (
        "الثغرة: " + f.title + "\n"
        "النوع: " + f.category + "\n"
        "الشدة: " + f.severity + "\n"
        "الدليل: " + (f.evidence or "")[:400] + "\n"
        "الوصف الحالي: " + (f.description or "") + "\n"
        "الحل الحالي: " + (f.fix or "") + "\n"
        "اكتب JSON فيه explanation, impact, exploit_concept, fix, fix_check, references "
        "(references: روابط موثوقة زي OWASP/MDN لو متأكد منها فقط)."
    )
    txt = await _openai_chat(prompt) or await _hf_chat(prompt)
    parsed = _parse_json(txt)
    if parsed:
        out = {k: parsed.get(k) or base[k] for k in base}
        out["references"] = parsed.get("references") or base["references"]
        used = globals().get("_USED_MODEL") or (HF_MODEL if HF_TOKEN else "openai-compatible")
        out["provider"] = ("hf:" + HF_MODEL) if (HF_TOKEN and not AI_BASE) else ("llm:" + str(used))
    else:
        out = dict(base)
        out["provider"] = "knowledge-base"
        if globals().get("_LAST_ERR"):
            out["provider_note"] = "تعذّر الاتصال بالموديل: " + str(globals()["_LAST_ERR"])
    out["answer"] = {
        "what": f.title,
        "where": f"{(meta or {}).get('final_url', '')} — {f.category}",
        "evidence": f.evidence,
        "risk": f"{f.severity} · ثقة: {getattr(f, 'confidence', 'needs_review')}",
        "fix": out["fix"],
        "verify": out["fix_check"],
    }
    return out
