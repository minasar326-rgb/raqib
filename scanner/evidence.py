"""Evidence & Confidence Engine.

كل نتيجة بتاخد سجل دليل: الطلب اللي اتعمل، جزء منظّف من الرد، وقت الاكتشاف،
الاختبار اللي أنتجها، إصدار القاعدة، ومستوى الثقة. مفيش أسرار بتتخزن:
القيم الحساسة بتتشال قبل التخزين (إخفاء جزئي + hash).
"""
import hashlib, re, time, uuid
from datetime import datetime, timezone

SECRET_KEYS = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|cookie|session|bearer)\s*[:=]\s*([^\s,;\"']{4,})")
LONG_TOKEN = re.compile(r"\b([A-Za-z0-9_\-]{24,})\b")

RULE_VERSION = "2026.12.1"
ENGINE_VERSION = "1.0.0"


def sanitize(text: str, limit: int = 800) -> str:
    """يشيل الأسرار من أي نص قبل ما يتخزن كدليل."""
    if not text:
        return ""
    t = SECRET_KEYS.sub(lambda m: m.group(1) + ": [REDACTED]", text)
    t = LONG_TOKEN.sub(lambda m: m.group(1)[:4] + "…" + m.group(1)[-2:], t)
    return t[:limit]


def make_evidence(test_id, request_desc, response_excerpt, status_code=None, headers=None):
    ev = {
        "id": "ev_" + uuid.uuid4().hex[:12],
        "test": test_id,
        "rule_version": RULE_VERSION,
        "engine_version": ENGINE_VERSION,
        "detected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "request": sanitize(request_desc, 400),
        "response_excerpt": sanitize(response_excerpt, 800),
        "status_code": status_code,
        "headers_subset": {k: sanitize(v, 120) for k, v in (headers or {}).items()} if headers else {},
    }
    ev["content_hash"] = hashlib.sha256(
        (ev["request"] + ev["response_excerpt"] + str(status_code)).encode("utf-8")).hexdigest()[:32]
    return ev


def confidence_for(deterministic: bool, verified: bool, evidence_strength: str = "strong"):
    """مستوى الثقة: confirmed / probable / needs_review.

    deterministic: هل الاختبار حتمي (هيدر موجود أو لأ)؟
    verified: هل اتأكدنا بإعادة الاختبار؟
    evidence_strength: قوة الدليل (strong/medium/weak).
    """
    if deterministic and verified:
        return "confirmed"
    if deterministic or (verified and evidence_strength in ("strong", "medium")):
        return "probable"
    return "needs_review"
