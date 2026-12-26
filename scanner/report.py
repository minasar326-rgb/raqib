"""توليد تقرير عربي (HTML) قابل للتنزيل والطباعة إلى PDF."""
import html
import datetime
from .models import SEVERITY_AR, SEVERITY_WEIGHT

BADGE = {
    "critical": "#b42318", "high": "#d97706", "medium": "#b7791f",
    "low": "#0969da", "info": "#57606a",
}


def _e(s):
    return html.escape(str(s or ""))


def build_report(scan) -> str:
    f = scan.get("findings", [])
    score = scan.get("score", {})
    target = scan.get("url", "")
    risk = score.get("risk", 0)
    grade = score.get("grade", "")
    counts = score.get("counts", {})
    when = datetime.datetime.fromtimestamp(scan.get("created", 0)).strftime("%Y-%m-%d %H:%M")
    color = "#b42318" if risk >= 70 else "#d97706" if risk >= 45 else "#b7791f" if risk >= 20 else "#1a7f37"

    rows = []
    for i, x in enumerate(f, 1):
        sev = x.get("severity", "info")
        refs = "".join(f'<li><a href="{_e(r)}">{_e(r)}</a></li>' for r in (x.get("refs") or [])[:4])
        cve_bits = []
        if x.get("cve"):
            cve_bits.append(f"CVE: {_e(x['cve'])}")
        if x.get("cvss") is not None:
            cve_bits.append(f"CVSS: {x['cvss']}")
        if x.get("epss") is not None:
            cve_bits.append(f"EPSS: {round(x['epss']*100,1)}%")
        if x.get("in_kev"):
            cve_bits.append("في CISA KEV")
        rows.append(f"""
      <article class="finding">
        <header>
          <span class="badge" style="background:{BADGE.get(sev,'#57606a')}">{_e(SEVERITY_AR.get(sev,sev))}</span>
          <h3>{i}. {_e(x.get('title'))}</h3>
        </header>
        {f'<p class="cve">{_e(" · ".join(cve_bits))}</p>' if cve_bits else ''}
        {f'<p>{_e(x.get("description"))}</p>' if x.get('description') else ''}
        {f'<div class="block"><b>الدليل:</b><pre>{_e(x.get("evidence"))}</pre></div>' if x.get('evidence') else ''}
        {f'<div class="block"><b>الأثر:</b> {_e(x.get("impact"))}</div>' if x.get('impact') else ''}
        {f'<div class="block"><b>إزاي تتستغل:</b> {_e(x.get("exploit"))}</div>' if x.get('exploit') else ''}
        {f'<div class="block fix"><b>إزاي تتقفل:</b> {_e(x.get("fix"))}</div>' if x.get('fix') else ''}
        {f'<div class="block"><b>مراجع:</b><ul>{refs}</ul></div>' if refs else ''}
      </article>""")

    summary_cards = "".join(
        f'<div class="card"><span class="num" style="color:{BADGE.get(k,"#57606a")}">{counts.get(k,0)}</span>'
        f'<span class="lbl">{_e(SEVERITY_AR[k])}</span></div>'
        for k in ("critical", "high", "medium", "low", "info"))

    return f"""<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>تقرير فحص أمان — {_e(target)}</title>
<style>
  body {{ font-family: "Segoe UI", system-ui, sans-serif; max-width: 52rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.9; color:#1f2328; }}
  h1 {{ font-size: 1.5rem; margin-bottom: .2rem; }}
  .sub {{ color:#57606a; font-size:.9rem; margin-bottom:1.4rem; }}
  .hero {{ display:flex; align-items:center; gap:1.4rem; background:#f6f8fa; border:1px solid #d0d7de; border-radius:12px; padding:1.2rem; }}
  .risk {{ font-size:2.6rem; font-weight:700; color:{color}; line-height:1; }}
  .risk small {{ font-size:.85rem; font-weight:400; color:#57606a; display:block; }}
  .cards {{ display:flex; gap:.8rem; flex-wrap:wrap; margin:1.2rem 0; }}
  .card {{ flex:1; min-width:6rem; text-align:center; border:1px solid #d0d7de; border-radius:10px; padding:.6rem; }}
  .card .num {{ display:block; font-size:1.5rem; font-weight:700; }}
  .card .lbl {{ font-size:.8rem; color:#57606a; }}
  .finding {{ border:1px solid #d0d7de; border-radius:10px; padding:1rem; margin:1rem 0; page-break-inside: avoid; }}
  .finding h3 {{ font-size:1.05rem; display:inline; margin:0; }}
  .badge {{ color:#fff; border-radius:6px; padding:.15rem .55rem; font-size:.78rem; margin-inline-end:.5rem; }}
  pre {{ background:#f6f8fa; padding:.6rem; border-radius:8px; overflow-x:auto; direction:ltr; text-align:left; font-size:.8rem; }}
  .block {{ margin:.45rem 0; }}
  .fix {{ background:#eefbf1; border-inline-start:3px solid #1a7f37; padding:.4rem .6rem; border-radius:6px; }}
  .cve {{ color:#57606a; font-size:.85rem; margin:.3rem 0; }}
  ul {{ margin:.2rem 0; padding-inline-start:1.2rem; }}
  .legal {{ margin-top:2rem; font-size:.82rem; color:#57606a; border-top:1px solid #d0d7de; padding-top:1rem; }}
  @media print {{ body {{ margin:0; }} .finding {{ break-inside: avoid; }} }}
</style></head>
<body>
  <h1>تقرير فحص أمان الموقع</h1>
  <div class="sub">الهدف: <bdi dir="ltr">{_e(target)}</bdi> · التاريخ: {_e(when)} · نوع الفحص: {_e(scan.get('mode_ar','سلبي'))}</div>

  <div class="hero">
    <div class="risk">{risk}<small>من 100</small></div>
    <div>
      <div style="font-size:1.15rem;font-weight:600">{_e(grade)}</div>
      <div class="sub" style="margin:0">درجة الخطورة الأعلى = وضع أسوأ. محسوبة من شدة كل ثغرة وعددها، والثغرات المستغلة فعليًا (KEV) بتتقاس بأعلى وزن.</div>
    </div>
  </div>

  <div class="cards">{summary_cards}</div>

  <h2 style="font-size:1.15rem">الثغرات مرتبة بالأهم</h2>
  {''.join(rows) if rows else '<p>مافيش ملاحظات في نطاق الفحص ده.</p>'}

  <div class="legal">
    <b>تنبيه قانوني:</b> الفحص النشط بيشتغل بس على نطاق اتأكد إن صاحبه بيملكه (ملف تحقق أو سجل DNS).
    الفحص السلبي بيقرأ بيانات عامة فقط. ممنوع استخدام المنصة على مواقع مش ملكك.
    <br>الأداة: Raqib — محرك فحص مفتوح المصدر (Nuclei + فحص سلبي مخصص + NVD/EPSS/CISA KEV).
  </div>
</body></html>"""
