"""نماذج البيانات الأساسية: الثغرة، شدتها، ودرجة الموقع النهائية."""
from dataclasses import dataclass, field, asdict
from typing import Optional

# أوزان الخطورة المستخدمة في درجة الموقع (0-100، الأعلى أسوأ)
SEVERITY_WEIGHT = {
    "critical": 60.0,
    "high": 35.0,
    "medium": 15.0,
    "low": 5.0,
    "info": 0.0,
}

SEVERITY_AR = {
    "critical": "حرجة",
    "high": "عالية",
    "medium": "متوسطة",
    "low": "منخفضة",
    "info": "معلومة",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    id: str
    title: str                 # عنوان عربي قصير
    severity: str              # critical | high | medium | low | info
    category: str              # headers | tls | cookies | exposure | secrets | firebase | dns | server | active | cve
    description: str = ""      # شرح المشكلة
    evidence: str = ""         # الدليل الفعلي (هيدر، مسار، مقتطف)
    impact: str = ""           # الأثر
    exploit: str = ""          # إزاي تتستغل
    fix: str = ""              # إزاي تتقفل
    refs: list = field(default_factory=list)
    cve: Optional[str] = None
    cvss: Optional[float] = None
    epss: Optional[float] = None
    in_kev: Optional[bool] = None
    template: Optional[str] = None
    # Evidence & Confidence Engine
    confidence: str = "probable"        # confirmed | probable | needs_review
    evidence_record: dict = field(default_factory=dict)
    risk: dict = field(default_factory=dict)
    ai: dict = field(default_factory=dict)
    status: str = "new"                 # new | confirmed | needs_review | false_positive | accepted_risk | fixed | reopened
    verification: dict = field(default_factory=dict)
    compliance: dict = field(default_factory=dict)
    control: str = "owner"             # owner = تقدر تصلحها، hosting = بتتحكم فيها الاستضافة
    owner_actionable: bool = True      # False لو الإصلاح مش في إيد صاحب الموقع
    out_of_control: str = ""           # سبب إن ده مش في إيده
    exception: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


def site_risk_score(findings) -> dict:
    """درجة خطر واحدة 0-100 + تفكيكها.

    بتدمج الاحتمالات: كل ثغرة بتزوّد احتمال الاختراق، والدرجة النهائية
    هي احتمال مرجّح (مش مجموع) عشان عشرين ملاحظة منخفضة متساويش ثغرة حرجة.
    """
    keep = 1.0
    for f in findings:
        w = SEVERITY_WEIGHT.get(f.severity, 0.0)
        if w > 0:
            keep *= (1.0 - w / 100.0)
    risk = round(100.0 * (1.0 - keep), 1)
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    if risk >= 70:
        grade = "خطر عالي جدًا"
    elif risk >= 45:
        grade = "خطر عالي"
    elif risk >= 20:
        grade = "خطر متوسط"
    elif risk > 0:
        grade = "خطر منخفض"
    else:
        grade = "لا توجد ملاحظات"
    return {"risk": risk, "grade": grade, "counts": counts}


def sort_findings(findings):
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.title))
