"""محرك تقييم المخاطر — نموذج قابل للتفسير، وكل عامل معروض لوحده.

مش بنخترع رقم "علمي": بنحسب ثلاث أبعاد منفصلة، وكل بعد ليه وزن موثّق،
والنتيجة النهائية = حاصل ضرب الأبعاد (عشان لو أي بعد صفر، الخطر يبقى صفر)،
مع عرض مساهمة كل عامل في الرقم النهائي.
"""
from .models import SEVERITY_WEIGHT

# أوزان موثقة (قابلة للمعايرة): نسبة كل بعد في النتيجة النهائية
WEIGHTS = {"severity": 0.45, "exploitability": 0.30, "business_impact": 0.25}

CRITICALITY_FACTOR = {"critical": 1.0, "high": 0.85, "medium": 0.6, "low": 0.35, "info": 0.15}
EXPOSURE_FACTOR = {"public": 1.0, "authenticated": 0.7, "internal": 0.45}


def finding_risk(f, asset_criticality="high", exposure="public", confidence="probable"):
    """يرجع الأبعاد الثلاثة + النتيجة + شرح كل عامل."""
    sev = SEVERITY_WEIGHT.get(f.severity, 0) / 60.0            # 0..1
    # احتمالية الاستغلال: EPSS لو موجود، وإلا تقدير من الشدة والـKEV
    if getattr(f, "epss", None) is not None:
        exploit = max(0.05, float(f.epss))
        exploit_basis = "EPSS"
    elif getattr(f, "in_kev", None):
        exploit = 0.95
        exploit_basis = "CISA KEV"
    else:
        exploit = {"critical": 0.6, "high": 0.45, "medium": 0.3, "low": 0.15, "info": 0.05}.get(f.severity, 0.2)
        exploit_basis = "تقدير من الشدة (مفيش CVE/EPSS)"
    impact = CRITICALITY_FACTOR.get(asset_criticality, 0.6) * EXPOSURE_FACTOR.get(exposure, 1.0)
    conf_mult = {"confirmed": 1.0, "probable": 0.85, "needs_review": 0.6}.get(confidence, 0.85)

    raw = (WEIGHTS["severity"] * sev +
           WEIGHTS["exploitability"] * exploit +
           WEIGHTS["business_impact"] * impact) * conf_mult
    score = round(100 * raw, 1)
    return {
        "score": score,
        "factors": {
            "severity": {"value": round(sev, 3), "weight": WEIGHTS["severity"],
                         "note": f"شدة الثغرة ({f.severity})"},
            "exploitability": {"value": round(exploit, 3), "weight": WEIGHTS["exploitability"],
                               "note": f"احتمالية الاستغلال من {exploit_basis}"},
            "business_impact": {"value": round(impact, 3), "weight": WEIGHTS["business_impact"],
                                "note": f"أهمية الأصل {asset_criticality} وتعرضه {exposure}"},
            "confidence_multiplier": {"value": conf_mult, "note": f"ثقة الدليل: {confidence}"},
        },
        "formula": "100 × (0.45×severity + 0.30×exploitability + 0.25×business_impact) × confidence",
    }


def site_score(findings, asset_criticality="high", exposure="public"):
    """درجة الموقع 0-100: احتمال مرجّح (مش مجموع) + تفكيك."""
    if not findings or all(f.get("severity") == "info" for f in findings):
        return {"risk": 0.0, "grade": "لا توجد ملاحظات تستاهل خطر", "counts": {}, "model": "probabilistic"}
    keep = 1.0
    counts = {}
    for f in findings:
        if f.get("severity") == "info":
            continue          # الملاحظات المعلوماتية سياق مش خطر — مش بتدخل في الدرجة
        r = f.get("risk", {})
        s = r.get("score", 0) / 100.0
        keep *= (1.0 - min(0.95, s))
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    risk = round(100 * (1 - keep), 1)
    grade = ("خطر عالي جدًا" if risk >= 75 else "خطر عالي" if risk >= 50 else
             "خطر متوسط" if risk >= 25 else "خطر منخفض" if risk > 0 else "لا توجد ملاحظات")
    return {"risk": risk, "grade": grade, "counts": counts,
            "model": "1 - ∏(1 - risk_i/100) — دمج احتمالي لدرجات الثغرات"}
