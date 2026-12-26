"""توليد تقرير PDF عربي (RTL) على السيرفر باستخدام fpdf2 + تشكيل عربي."""
import datetime
from pathlib import Path

import arabic_reshaper
from bidi.algorithm import get_display
from fpdf import FPDF

from .models import SEVERITY_AR

BASE = Path(__file__).resolve().parent.parent
FONT = str(BASE / "assets" / "fonts" / "RaqibSans-Regular.ttf")
FONT_B = str(BASE / "assets" / "fonts" / "RaqibSans-Bold.ttf")
def _fonts(pdf):
    """خط واحد بيغطي العربي واللاتيني مع بعض (IBM Plex Sans Arabic)."""
    pdf.add_font("ar", "", FONT)
    pdf.add_font("ar", "B", FONT_B)
COLORS = {"critical": (180, 35, 24), "high": (217, 119, 6), "medium": (183, 121, 31),
          "low": (9, 105, 218), "info": (87, 96, 106)}
CONF_AR = {"confirmed": "مؤكد", "probable": "مرجّح", "needs_review": "يحتاج مراجعة"}


def _num(v):
    try:
        f = float(v)
        return str(int(f)) if f == int(f) else str(round(f, 1))
    except Exception:
        return str(v)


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


def build_pdf(scan, view="tech") -> bytes:
    if view == "exec":
        return _build_exec(scan)
    pdf = Report(orientation="P", unit="mm", format="A4")
    _fonts(pdf)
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
    risk = score.get("owner_risk") if score.get("owner_risk") is not None else score.get("risk", 0)
    pdf.set_font("ar", "B", 26)
    col = COLORS["critical"] if risk >= 75 else COLORS["high"] if risk >= 50 else COLORS["medium"] if risk >= 25 else (26, 127, 55)
    pdf.set_text_color(*col)
    pdf.cell(W, 14, _ar(f"درجة خطرك {_num(risk)} من 100 — {score.get('owner_grade') or score.get('grade','')}"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("ar", "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(W, 5, _ar("الدرجة من 100 — كل ما زاد الرقم زاد الخطر."), align="R", new_x="LMARGIN", new_y="NEXT")
    if score.get("hosting_risk") is not None:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(W, 5, _ar(f"درجة الاستضافة (مش مسؤوليتك ومش داخلة في الرقم): "
                                 f"{_num(score.get('hosting_risk'))} من 100 — "
                                 f"{score.get('hosting_count',0)} ملاحظة."), align="R", new_x="LMARGIN", new_y="NEXT")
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
            ("خارج سيطرتك", f.get("out_of_control") or "" if f.get("owner_actionable") is False else ""),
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


def _build_exec(scan) -> bytes:
    """تقرير تنفيذي قصير: القرار مش التفاصيل."""
    pdf = Report(orientation="P", unit="mm", format="A4")
    _fonts(pdf)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    W = pdf.w - 30

    pdf.set_font("ar", "B", 18)
    pdf.set_text_color(20, 20, 20)
    pdf.cell(W, 10, _ar("تقرير إداري تنفيذي"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("ar", "", 10)
    pdf.set_text_color(90, 90, 90)
    when = datetime.datetime.fromtimestamp(scan.get("created", 0)).strftime("%Y-%m-%d %H:%M")
    pdf.cell(W, 6, _ar(f"الهدف: {scan.get('url','')}"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(W, 6, _ar(f"التاريخ: {when} · المنظمة: {scan.get('org_name') or '—'}"), align="R",
             new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    score = scan.get("score", {})
    risk = score.get("owner_risk") if score.get("owner_risk") is not None else score.get("risk", 0)
    col = COLORS["critical"] if risk >= 75 else COLORS["high"] if risk >= 50 else COLORS["medium"] if risk >= 25 else (26, 127, 55)
    pdf.set_font("ar", "B", 24)
    pdf.set_text_color(*col)
    pdf.cell(W, 13, _ar(f"درجة خطرك {_num(risk)} من 100 — {score.get('owner_grade') or score.get('grade','')}"), align="R",
             new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("ar", "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(W, 5, _ar("الدرجة من 100 — كل ما زاد الرقم زاد الخطر."), align="R", new_x="LMARGIN", new_y="NEXT")
    counts = score.get("counts", {})
    pdf.set_font("ar", "", 10)
    pdf.set_text_color(60, 60, 60)
    pdf.cell(W, 7, _ar(" · ".join(f"{SEVERITY_AR[k]}: {counts.get(k,0)}" for k in ("critical", "high", "medium", "low"))),
             align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    sc = scan.get("score") or {}
    if sc.get("owner_risk") is not None:
        pdf.set_font("ar", "", 10)
        pdf.set_text_color(40, 70, 120)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(W, 6, _ar(f"خطرك: {_num(sc.get('owner_risk'))} من 100 ({sc.get('owner_count',0)} ملاحظة) · "
                                 f"درجة الاستضافة: {_num(sc.get('hosting_risk'))} من 100 "
                                 f"({sc.get('hosting_count',0)} ملاحظة) — مش مسؤوليتك."), align="R",
                       new_x="LMARGIN", new_y="NEXT")
    f_list = sorted(scan.get("findings", []),
                    key=lambda x: (x.get("control", "owner") != "owner",
                                   -(x.get("risk") or {}).get("score", 0)))[:6]
    pdf.set_font("ar", "B", 12)
    pdf.set_text_color(30, 30, 30)
    pdf.cell(W, 8, _ar("أهم المخاطر على الأعمال"), align="R", new_x="LMARGIN", new_y="NEXT")
    for i, f in enumerate(f_list, 1):
        sev = f.get("severity", "info")
        pdf.set_font("ar", "B", 10)
        pdf.set_text_color(*COLORS.get(sev, (90, 90, 90)))
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(W, 6, _ar(f"{i}. {f.get('title','')} — {SEVERITY_AR.get(sev,sev)} · "
                                 f"{_num((f.get('risk') or {}).get('score','—'))} من 100"),
                       align="R", new_x="LMARGIN", new_y="NEXT")
        a = f.get("ai") or {}
        pdf.set_font("ar", "", 9)
        pdf.set_text_color(60, 60, 60)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(W, 5.2, _ar("الأثر: " + (a.get("impact") or f.get("impact") or "")[:260]),
                       align="R", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)

    pdf.ln(2)
    pdf.set_font("ar", "B", 12)
    pdf.set_text_color(30, 30, 30)
    pdf.cell(W, 8, _ar("القرارات المطلوبة"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("ar", "", 9)
    pdf.set_text_color(60, 60, 60)
    for f in f_list[:5]:
        a = f.get("ai") or {}
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(W, 5.2, _ar(f"• {f.get('title','')}: " + (a.get("fix") or f.get("fix") or "")[:200]),
                       align="R", new_x="LMARGIN", new_y="NEXT")

    p = scan.get("posture") or {}
    if p.get("checks"):
        pdf.ln(2)
        pdf.set_font("ar", "B", 12)
        pdf.set_text_color(30, 30, 30)
        pdf.cell(W, 8, _ar("وضع البنية التحتية"), align="R", new_x="LMARGIN", new_y="NEXT")
        s = p.get("summary", {})
        pdf.set_font("ar", "", 9)
        pdf.set_text_color(60, 60, 60)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(W, 5.2, _ar(f"المزوّد: {p.get('provider') or 'غير معروف'} · سليم {s.get('pass',0)} · "
                                   f"تحتاج مراجعة {s.get('warn',0)} · خلل {s.get('fail',0)} · التقييم: {p.get('grade','')}"),
                       align="R", new_x="LMARGIN", new_y="NEXT")
        for c in p.get("checks", [])[:8]:
            if c.get("status") == "pass":
                continue
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(W, 5, _ar(f"• {c.get('title')}: {c.get('detail')}"), align="R",
                           new_x="LMARGIN", new_y="NEXT")

    cs = scan.get("compliance_summary") or {}
    ow = (cs.get("owasp") or {}).get("controls") or []
    if ow:
        pdf.ln(2)
        pdf.set_font("ar", "B", 12)
        pdf.set_text_color(30, 30, 30)
        pdf.cell(W, 8, _ar("الالتزام بالمعايير — OWASP Top 10"), align="R", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("ar", "", 9)
        pdf.set_text_color(60, 60, 60)
        for c in ow:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(W, 5, _ar(f"• {c.get('id')} {c.get('name')} — {c.get('count')} نتيجة"), align="R",
                           new_x="LMARGIN", new_y="NEXT")

    pdf.ln(3)
    pdf.set_font("ar", "", 8)
    pdf.set_text_color(110, 110, 110)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(W, 4.6, _ar("التفاصيل التقنية والأدلة في التقرير الفني. الفحص النشط وفحص الصلاحيات "
                               "بيشتغلوا فقط بعد إثبات ملكية النطاق."), align="R", new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())
