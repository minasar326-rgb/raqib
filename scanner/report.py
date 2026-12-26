"""توليد تقرير عربي (HTML) قابل للتنزيل والطباعة إلى PDF."""
import html, datetime
from .models import SEVERITY_AR

BADGE = {"critical": "#b42318", "high": "#d97706", "medium": "#b7791f",
         "low": "#0969da", "info": "#57606a"}
CONF_AR = {"confirmed": "مؤكد", "probable": "مرجّح", "needs_review": "يحتاج مراجعة"}


def _e(s):
    return html.escape(str(s if s is not None else ""))


def _factor_rows(f):
    r = f.get("risk") or {}
    fac = r.get("factors") or {}
    if not fac:
        return ""
    rows = []
    for key, label in (("severity", "شدة الثغرة"), ("exploitability", "احتمالية الاستغلال"),
                       ("business_impact", "تأثير العمل")):
        v = fac.get(key, {})
        rows.append(f"<tr><td>{label}</td><td>{v.get('value')}</td><td>{v.get('weight')}</td>"
                    f"<td>{_e(v.get('note'))}</td></tr>")
    cm = fac.get("confidence_multiplier", {})
    rows.append(f"<tr><td>معامل الثقة</td><td>{cm.get('value')}</td><td>—</td><td>{_e(cm.get('note'))}</td></tr>")
    return ("<table class='factors'><thead><tr><th>العامل</th><th>القيمة (0–1)</th><th>الوزن</th>"
            "<th>التفسير</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def build_report(scan) -> str:
    f_list = scan.get("findings", [])
    score = scan.get("score", {})
    target = scan.get("url", "")
    risk = score.get("risk", 0)
    grade = score.get("grade", "")
    counts = score.get("counts", {})
    when = datetime.datetime.fromtimestamp(scan.get("created", 0)).strftime("%Y-%m-%d %H:%M")
    color = "#b42318" if risk >= 75 else "#d97706" if risk >= 50 else "#b7791f" if risk >= 25 else "#1a7f37"
    eng = scan.get("engine", {})

    blocks = []
    for i, x in enumerate(f_list, 1):
        sev = x.get("severity", "info")
        conf = x.get("confidence", "probable")
        cve_bits = []
        if x.get("cve"):
            cve_bits.append("CVE: " + _e(x["cve"]))
        if x.get("cvss") is not None:
            cve_bits.append("CVSS: " + str(x["cvss"]))
        if x.get("epss") is not None:
            cve_bits.append("EPSS: " + str(round(x["epss"] * 100, 1)) + "%")
        if x.get("in_kev"):
            cve_bits.append("في CISA KEV")
        ai_d = x.get("ai") or {}
        ans = ai_d.get("answer") or {}
        refs = "".join(f'<li><a href="{_e(r)}">{_e(r)}</a></li>' for r in (ai_d.get("references") or [])[:5])
        ev = x.get("evidence_record") or {}
        blocks.append(f"""
    <article class="finding">
      <header>
        <span class="badge" style="background:{BADGE.get(sev,'#57606a')}">{_e(SEVERITY_AR.get(sev,sev))}</span>
        <span class="conf">{_e(CONF_AR.get(conf, conf))}</span>
        <span class="rscore">{_e((x.get('risk') or {}).get('score','—'))}/100</span>
        <h3>{i}. {_e(x.get('title'))}</h3>
      </header>
      {('<p class="cve">' + " · ".join(cve_bits) + '</p>') if cve_bits else ''}
      <div class="qa"><b>١) إيه المشكلة؟</b> {_e(x.get('title'))}</div>
      <div class="qa"><b>٢) فين بالظبط؟</b> <bdi dir="ltr">{_e(x.get('evidence_record',{}).get('request',''))}</bdi></div>
      <div class="qa"><b>٣) الدليل:</b><pre>{_e(ev.get('response_excerpt') or x.get('evidence'))}</pre>
        <div class="meta">اختبار: {_e(ev.get('test'))} · وقت الاكتشاف: {_e(ev.get('detected_at'))} ·
        إصدار القاعدة: {_e(ev.get('rule_version'))} · بصمة الدليل: {_e(ev.get('content_hash'))}</div></div>
      <div class="qa"><b>٤) الخطورة والتأثير:</b> {_e(ai_d.get('impact') or x.get('impact'))}</div>
      <div class="qa"><b>٥) الحل وإزاي تتأكد:</b> {_e(ai_d.get('fix') or x.get('fix'))}
        <div class="verify">تحقق: {_e(ans.get('verify') or '')}</div></div>
      {('<div class="qa"><b>السيناريو (مفاهيمي):</b> ' + _e(ai_d.get('exploit_concept')) + '</div>') if ai_d.get('exploit_concept') else ''}
      {_factor_rows(x)}
      {('<div class="qa"><b>مراجع:</b><ul>' + refs + '</ul></div>') if refs else ''}
      <div class="prov">مصدر الشرح: {_e(ai_d.get('provider','—'))}</div>
    </article>""")

    cards = "".join(
        f'<div class="card"><span class="num" style="color:{BADGE.get(k,"#57606a")}">{counts.get(k,0)}</span>'
        f'<span class="lbl">{_e(SEVERITY_AR[k])}</span></div>'
        for k in ("critical", "high", "medium", "low", "info"))

    return f"""<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>تقرير تقييم أمني — {_e(target)}</title>
<style>
  body {{ font-family:"Segoe UI",system-ui,sans-serif; max-width:54rem; margin:2rem auto; padding:0 1rem; line-height:1.9; color:#1f2328; }}
  h1 {{ font-size:1.5rem; margin-bottom:.2rem; }}
  .sub {{ color:#57606a; font-size:.9rem; margin-bottom:1.4rem; }}
  .hero {{ display:flex; align-items:center; gap:1.4rem; background:#f6f8fa; border:1px solid #d0d7de; border-radius:12px; padding:1.2rem; }}
  .risk {{ font-size:2.6rem; font-weight:700; color:{color}; line-height:1; }}
  .risk small {{ font-size:.85rem; font-weight:400; color:#57606a; display:block; }}
  .cards {{ display:flex; gap:.8rem; flex-wrap:wrap; margin:1.2rem 0; }}
  .card {{ flex:1; min-width:6rem; text-align:center; border:1px solid #d0d7de; border-radius:10px; padding:.6rem; }}
  .card .num {{ display:block; font-size:1.5rem; font-weight:700; }}
  .card .lbl {{ font-size:.8rem; color:#57606a; }}
  .finding {{ border:1px solid #d0d7de; border-radius:10px; padding:1rem; margin:1rem 0; page-break-inside:avoid; }}
  .finding h3 {{ font-size:1.05rem; display:inline; margin:0; }}
  .badge {{ color:#fff; border-radius:6px; padding:.15rem .55rem; font-size:.78rem; margin-inline-end:.4rem; }}
  .conf {{ background:#eef2f6; border-radius:6px; padding:.12rem .5rem; font-size:.75rem; margin-inline-end:.4rem; }}
  .rscore {{ background:#fff4e5; border-radius:6px; padding:.12rem .5rem; font-size:.75rem; }}
  .qa {{ margin:.4rem 0; }}
  .meta {{ color:#57606a; font-size:.75rem; margin-top:.25rem; }}
  .verify {{ background:#eefbf1; border-inline-start:3px solid #1a7f37; padding:.3rem .6rem; border-radius:6px; margin-top:.3rem; font-size:.9rem; }}
  .prov {{ color:#57606a; font-size:.75rem; margin-top:.4rem; }}
  pre {{ background:#f6f8fa; padding:.6rem; border-radius:8px; overflow-x:auto; direction:ltr; text-align:left; font-size:.78rem; }}
  table.factors {{ width:100%; border-collapse:collapse; margin:.6rem 0; font-size:.82rem; }}
  table.factors th, table.factors td {{ border-bottom:1px solid #e5e7eb; padding:.35rem; text-align:right; }}
  ul {{ margin:.2rem 0; padding-inline-start:1.2rem; }}
  .legal {{ margin-top:2rem; font-size:.82rem; color:#57606a; border-top:1px solid #d0d7de; padding-top:1rem; }}
  @media print {{ body {{ margin:0; }} .finding {{ break-inside:avoid; }} }}
</style></head>
<body>
  <h1>تقرير تقييم أمني</h1>
  <div class="sub">الهدف: <bdi dir="ltr">{_e(target)}</bdi> · التاريخ: {_e(when)} · نوع الفحص: {_e(scan.get('mode_ar','سلبي'))} · مدة الفحص: {_e(scan.get('duration','—'))} ثانية</div>
  <div class="hero">
    <div class="risk">{risk}<small>من 100</small></div>
    <div>
      <div style="font-size:1.15rem;font-weight:600">{_e(grade)}</div>
      <div class="sub" style="margin:0">الدرجة محسوبة من درجة كل ثغرة (شدة + احتمالية استغلال + تأثير العمل) مدموجة باحتمال مركّب. طريقة الحساب موضّحة تحت كل نتيجة.</div>
    </div>
  </div>
  <div class="cards">{cards}</div>
  <h2 style="font-size:1.15rem">الثغرات مرتبة بالأهم</h2>
  {''.join(blocks) if blocks else '<p>مافيش ملاحظات في نطاق الفحص ده.</p>'}
  <div class="legal">
    <b>نطاق الفحص والأدوات:</b> فحص {_e(scan.get('mode_ar','سلبي'))} — محرك {_e(eng.get('engine_version'))}، إصدار القواعد {_e(eng.get('rule_version'))}،
    مصادر المعلومات: {_e('، '.join(eng.get('sources', [])))}. طبقة الشرح: {_e(eng.get('ai_provider','—'))}.
    الاختبارات غير المنفذة: الاستغلال الفعلي، الهندسة الاجتماعية، فحص البنية التحتية الداخلية.<br>
    <b>تنبيه قانوني:</b> الفحص النشط بيشتغل فقط بعد إثبات ملكية النطاق. استخدام المنصة على نطاقات مش ملكك ممنوع.
  </div>
</body></html>"""
