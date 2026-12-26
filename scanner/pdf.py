"""توليد تقرير PDF عربي (RTL) على السيرفر باستخدام fpdf2 + تشكيل عربي."""
import datetime
from pathlib import Path

import arabic_reshaper
from bidi.algorithm import get_display
from fpdf import FPDF

from .models import SEVERITY_AR

BASE = Path(__file__).resolve().parent.parent
FONT = str(BASE / "assets" / "fonts" / "NotoSansArabic-Regular.ttf")
FONT_B = str(BASE / "assets" / "fonts" / "NotoSansArabic-Bold.ttf")
COLORS = {"critical": (180, 35, 24), "high": (217, 119, 6), "medium": (183, 121, 31),
          "low": (9, 105, 218), "info": (87, 96, 106)}
CONF_AR = {"confirmed": "مؤكد", "probable": "مرجّح", "needs_review": "يحتاج مراجعة"}


def _ar(t):
    """تشكيل الحروف العربية + اتجاه RTL."""
    if not t:
        return ""
    return get_display(arabic_reshaper.reshape(str(t)))


class Report(FPDF):
    def header(self):
        self.set_font("ar", "B", 9)
        self.set_text_color(120, 120, 120)
        self.cell(0, 6, _ar("رَاقِب — تقرير تقييم أمني"), align="R")
        self.ln(8)

    def footer(self):
        self.set_y(-12)
        self.set_font("ar", "", 8)
        self.set_text_color(150, 150, 150)
        self.cell(0, 6, _ar(f"صفحة {self.page_no()}"), align="C")


def build_pdf(scan) -> bytes:
    pdf = Report(orientation="P", unit="mm", format="A4")
    pdf.add_font("ar", "", FONT)
    pdf.add_font("ar", "B", FONT_B)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    W = pdf.w - 30

    # العنوان
    pdf.set_font("ar", "B", 18)
    pdf.set_text_color(20, 20, 20)
    pdf.cell(W, 10, _ar("تقرير تقييم أمني"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("ar", "", 10)
    pdf.set_text_color(90, 90, 90)
    when = datetime.datetime.fromtimestamp(scan.get("created", 0)).strftime("%Y-%m-%d %H:%M")
    pdf.cell(W, 6, _ar(f"الهدف: {scan.get('url','')}"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(W, 6, _ar(f"التاريخ: {when} · نوع الفحص: {scan.get('mode_ar','سلبي')} · المدة: {scan.get('duration','—')} ثانية"),
             align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    score = scan.get("score", {})
    risk = score.get("risk", 0)
    pdf.set_font("ar", "B", 26)
    col = COLORS["critical"] if risk >= 75 else COLORS["high"] if risk >= 50 else COLORS["medium"] if risk >= 25 else (26, 127, 55)
    pdf.set_text_color(*col)
    pdf.cell(W, 14, _ar(f"درجة الخطورة {risk} من 100 — {score.get('grade','')}"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("ar", "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(W, 5, _ar(score.get("model", "")), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    counts = score.get("counts", {})
    pdf.set_font("ar", "B", 10)
    pdf.set_text_color(30, 30, 30)
    line = " · ".join(f"{SEVERITY_AR[k]}: {counts.get(k,0)}" for k in ("critical", "high", "medium", "low", "info"))
    pdf.cell(W, 7, _ar(line), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    pdf.set_font("ar", "B", 12)
    pdf.cell(W, 8, _ar("الثغرات مرتبة بالأهم"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)

    for i, f in enumerate(scan.get("findings", []), 1):
        sev = f.get("severity", "info")
        a = f.get("ai") or {}
        ans = a.get("answer") or {}
        r = (f.get("risk") or {}).get("score", "—")
        pdf.set_font("ar", "B", 10)
        pdf.set_text_color(*COLORS.get(sev, (90, 90, 90)))
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(W, 6, _ar(f"{i}. {f.get('title','')} — {SEVERITY_AR.get(sev,sev)} · {CONF_AR.get(f.get('confidence',''), '')} · {r} من 100"),
                       align="R", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("ar", "", 9)
        pdf.set_text_color(50, 50, 50)
        ev = (f.get("evidence_record") or {})
        rows = [
            ("المشكلة", a.get("explanation") or f.get("description") or f.get("title")),
            ("المكان", ev.get("request") or ""),
            ("الدليل", (ev.get("response_excerpt") or f.get("evidence") or "")[:300]),
            ("التأثير", a.get("impact") or f.get("impact") or ""),
            ("الحل", a.get("fix") or f.get("fix") or ""),
            ("التحقق", ans.get("verify") or ""),
        ]
        for label, val in rows:
            if not val:
                continue
            pdf.set_font("ar", "", 9)
            pdf.set_text_color(50, 50, 50)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(W, 5.2, _ar(f"{label}: {val}"), align="R", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)
        if pdf.get_y() > 250:
            pdf.add_page()

    pdf.add_page()
    pdf.set_font("ar", "B", 11)
    pdf.cell(W, 8, _ar("نطاق الفحص والمنهجية"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("ar", "", 9)
    eng = scan.get("engine", {})
    notes = [
        f"محرك: {eng.get('engine_version','')} · إصدار القواعد: {eng.get('rule_version','')}",
        f"مصادر المعلومات: {', '.join(eng.get('sources', []))}",
        f"طبقة الشرح: {eng.get('ai_provider','—')}",
        f"التحقق من الملكية: {'تم' if scan.get('verified') else 'لم يتم (الفحص العام فقط)'}",
        "اختبارات لم تُنفذ: الاستغلال الفعلي، الهندسة الاجتماعية، البنية التحتية الداخلية.",
        "تنبيه: الفحص النشط لا يبدأ إلا بعد إثبات ملكية النطاق. استخدام المنصة على نطاقات غير مصرّح بها ممنوع.",
    ]
    for n in notes:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(W, 5, _ar("• " + n), align="R", new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())
