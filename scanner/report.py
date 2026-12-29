"""توليد التقرير العربي (HTML): نسختين — تنفيذية للمدير، وفنية للفريق.

التنفيذي: صفحة أو اتنين، مخاطر بالأعمال وقرارات مطلوبة، بدون أدلة خام.
الفني: كل نتيجة بالأدلة والخطوات والمراجع وربطها بالمعايير.
"""
import datetime, html

from .models import SEVERITY_AR

BADGE = {"critical": "#b42318", "high": "#d97706", "medium": "#b7791f",
         "low": "#0969da", "info": "#57606a"}
CONF_AR = {"confirmed": "مؤكد", "probable": "مرجّح", "needs_review": "يحتاج مراجعة"}
STATUS_AR = {"new": "جديدة", "confirmed": "مؤكدة", "needs_review": "تحتاج مراجعة",
             "false_positive": "إنذار خاطئ", "accepted_risk": "مخاطرة مقبولة",
             "fixed": "اتصلحت", "reopened": "رجعت"}
CSS = """
  body { font-family:"Segoe UI",system-ui,sans-serif; max-width:56rem; margin:2rem auto; padding:0 1rem; line-height:1.9; color:#1f2328; }
  h1 { font-size:1.5rem; margin-bottom:.2rem; }
  h2 { font-size:1.12rem; margin-top:1.8rem; }
  .sub { color:#57606a; font-size:.9rem; margin-bottom:1.4rem; }
  .hero { display:flex; align-items:center; gap:1.4rem; background:#f6f8fa; border:1px solid #d0d7de; border-radius:12px; padding:1.2rem; }
  .risk { font-size:2.6rem; font-weight:700; line-height:1; }
  .risk small { font-size:.85rem; font-weight:400; color:#57606a; display:block; }
  .cards { display:flex; gap:.8rem; flex-wrap:wrap; margin:1.2rem 0; }
  .card { flex:1; min-width:6rem; text-align:center; border:1px solid #d0d7de; border-radius:10px; padding:.6rem; }
  .card .num { display:block; font-size:1.5rem; font-weight:700; }
  .card .lbl { font-size:.8rem; color:#57606a; }
  .finding { border:1px solid #d0d7de; border-radius:10px; padding:1rem; margin:1rem 0; page-break-inside:avoid; }
  .finding h3 { font-size:1.05rem; display:inline; margin:0; }
  .badge { color:#fff; border-radius:6px; padding:.15rem .55rem; font-size:.78rem; margin-inline-end:.4rem; }
  .conf { background:#eef2f6; border-radius:6px; padding:.12rem .5rem; font-size:.75rem; margin-inline-end:.4rem; }
  .rscore { background:#fff4e5; border-radius:6px; padding:.12rem .5rem; font-size:.75rem; }
  .qa { margin:.4rem 0; }
  .meta { color:#57606a; font-size:.75rem; margin-top:.25rem; }
  .verify { background:#eefbf1; border-inline-start:3px solid #1a7f37; padding:.3rem .6rem; border-radius:6px; margin-top:.3rem; font-size:.9rem; }
  .prov { color:#57606a; font-size:.75rem; margin-top:.4rem; }
  pre { background:#f6f8fa; padding:.6rem; border-radius:8px; overflow-x:auto; direction:ltr; text-align:left; font-size:.78rem; }
  table { width:100%; border-collapse:collapse; margin:.6rem 0; font-size:.84rem; }
  th, td { border-bottom:1px solid #e5e7eb; padding:.4rem; text-align:right; }
  th { background:#f6f8fa; font-weight:600; }
  ul { margin:.2rem 0; padding-inline-start:1.2rem; }
  .legal { margin-top:2rem; font-size:.82rem; color:#57606a; border-top:1px solid #d0d7de; padding-top:1rem; }
  .pill { display:inline-block; border-radius:999px; padding:.05rem .5rem; font-size:.72rem; background:#eef2f6; }
  .ok { color:#1a7f37; } .bad { color:#b42318; } .warn2 { color:#b7791f; }
  .top { display:grid; grid-template-columns:1fr auto; gap:.6rem; border:1px solid #d0d7de; border-radius:10px; padding:.8rem; margin:.7rem 0; }
  @media print { body { margin:0; } .finding { break-inside:avoid; } }
"""


def _e(s):
    return html.escape(str(s if s is not None else ""))


def _when(ts):
    try:
        return datetime.datetime.fromtimestamp(ts or 0).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return "—"


def _fmt(v):
    try:
        f = float(v)
        return str(int(f)) if f == int(f) else str(round(f, 1))
    except Exception:
        return str(v)


def _color(risk):
    return ("#b42318" if risk >= 75 else "#d97706" if risk >= 50 else
            "#b7791f" if risk >= 25 else "#1a7f37")


def _spark(trend):
    """خط اتجاه بسيط (SVG) لدرجة الخطر عبر الفحوصات."""
    pts = [t.get("risk") for t in (trend or []) if t.get("risk") is not None]
    if len(pts) < 2:
        return ""
    w, h = 260, 46
    mx = max(pts + [1])
    step = w / (len(pts) - 1)
    coords = " ".join(f"{i*step:.0f},{h - (v / mx) * (h - 6) - 3:.0f}" for i, v in enumerate(pts))
    return (f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="اتجاه الخطر">'
            f'<polyline fill="none" stroke="#b42318" stroke-width="2" points="{coords}"/>'
            f'<text x="0" y="12" font-size="9" fill="#57606a">اتجاه الخطر: {" → ".join(str(p) for p in pts[-4:])}</text></svg>')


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
    return ("<table><thead><tr><th>العامل</th><th>القيمة (0–1)</th><th>الوزن</th>"
            "<th>التفسير</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _compliance_rows(f):
    c = f.get("compliance") or {}
    if not c:
        return ""
    ow = c.get("owasp") or {}
    return (f"<div class='meta'>المعايير: OWASP {_e(ow.get('id'))} — {_e(ow.get('name'))} · "
            f"ASVS {_e(c.get('asvs'))} · WSTG {_e(c.get('wstg'))} · {_e(c.get('cwe'))}</div>")


def _posture_table(p):
    if not p:
        return ""
    rows = "".join(
        f"<tr><td>{_e(c.get('title'))}</td><td class='{'ok' if c.get('status')=='pass' else 'bad' if c.get('status')=='fail' else 'warn2'}'>"
        f"{ {'pass':'سليم','fail':'خلل','warn':'تحتاج مراجعة','info':'معلومة'}.get(c.get('status'), c.get('status')) }</td>"
        f"<td>{_e(c.get('detail'))}</td><td class='meta'>{_e(c.get('ref'))}</td></tr>"
        for c in p.get("checks", []))
    s = p.get("summary", {})
    return (f"<p class='sub'>مزوّد الاستضافة: <b>{_e(p.get('provider') or 'غير معروف')}</b> · "
            f"سليم {s.get('pass',0)} · تحتاج مراجعة {s.get('warn',0)} · خلل {s.get('fail',0)} · "
            f"التقييم: <b>{_e(p.get('grade'))}</b></p>"
            "<table><thead><tr><th>البند</th><th>الحالة</th><th>التفصيل</th><th>المرجع</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>")


def _recon_panel(r):
    """سطح الهجوم المكتشف بالاستطلاع السلبي: نطاقات فرعية، تقنيات، بريد، تسجيل، أرشيف."""
    if not r:
        return ""
    rows = []
    sub = r.get("subdomains") or {}
    if sub:
        rows.append(("نطاقات فرعية (سجلات الشفافية)", f"{sub.get('count', 0)} اسم · {len(sub.get('alive') or [])} بيرد",
                     " · ".join((sub.get("alive") or [])[:8]) or "—"))
        if sub.get("takeover"):
            rows.append(("احتمال اختطاف نطاق فرعي", "خطر", " · ".join(sub["takeover"][:6])))
    tech = r.get("tech") or {}
    if tech:
        rows.append(("التقنيات والإصدارات", f"{len(tech)} مكوّن",
                     " · ".join(f"{k} {v}".strip() for k, v in list(tech.items())[:10])))
    dns = r.get("dns") or {}
    if dns:
        rows.append(("البريد وDNS", dns.get("provider") or "غير محدد",
                     "MX: " + " · ".join((dns.get("mx") or [])[:3]) +
                     (" | DKIM: " + ", ".join(dns.get("dkim") or []) if dns.get("dkim") else " | DKIM: غير موجود")))
    w = r.get("whois") or {}
    if w:
        rows.append(("تسجيل النطاق", w.get("registrar") or "مخفي",
                     f"ينتهي: {(w.get('expires') or '—')[:10]}"))
    wb = r.get("wayback") or {}
    if wb:
        rows.append(("أرشيف الويب", f"{wb.get('paths', 0)} مسار",
                     " · ".join((wb.get("flagged") or [])[:6]) or "—"))
    if r.get("waf"):
        rows.append(("حماية أمام الموقع", r["waf"], "CDN/WAF"))
    if not rows:
        return ""
    body = "".join(f"<tr><td>{_e(a)}</td><td>{_e(b)}</td><td class='meta' dir='ltr'>{_e(c)}</td></tr>"
                   for a, b, c in rows)
    return ("<p class='sub'>اللي الموقع بيقوله عن نفسه من غير أي اختبار هجومي.</p>"
            "<table><thead><tr><th>البند</th><th>النتيجة</th><th>التفصيل</th></tr></thead>"
            f"<tbody>{body}</tbody></table>")


def _compliance_summary(cs):
    if not cs:
        return ""
    out = []
    for fw in ("owasp", "asvs", "wstg", "cwe"):
        d = cs.get(fw) or {}
        rows = "".join(f"<tr><td>{_e(c.get('id'))}</td><td>{_e(c.get('name'))}</td>"
                       f"<td>{c.get('count')}</td><td>{_e(SEVERITY_AR.get(c.get('worst'), c.get('worst')))}</td></tr>"
                       for c in d.get("controls", []))
        if not rows:
            continue
        out.append(f"<h3 style='font-size:.95rem;margin:.8rem 0 .2rem'>{_e(d.get('framework'))} — "
                   f"{d.get('flagged',0)} بند متأثر</h3><table><thead><tr><th>البند</th><th>الاسم</th>"
                   f"<th>عدد النتائج</th><th>أعلى شدة</th></tr></thead><tbody>{rows}</tbody></table>")
    return "".join(out)


def _exec_body(scan):
    f_list = scan.get("findings", [])
    score = scan.get("score", {})
    risk = score.get("owner_risk") if score.get("owner_risk") is not None else score.get("risk", 0)
    counts = score.get("owner_counts") or score.get("counts", {})
    top = sorted(f_list, key=lambda x: (x.get("control", "owner") != "owner",
                                        -(x.get("risk") or {}).get("score", 0)))[:6]
    cards = "".join(
        f'<div class="card"><span class="num" style="color:{BADGE.get(k,"#57606a")}">{counts.get(k,0)}</span>'
        f'<span class="lbl">{_e(SEVERITY_AR[k])}</span></div>'
        for k in ("critical", "high", "medium", "low"))
    tops = "".join(f"""
      <div class="top">
        <div>
          <span class="badge" style="background:{BADGE.get(f.get('severity'),'#57606a')}">{_e(SEVERITY_AR.get(f.get('severity'), f.get('severity')))}</span>
          <b>{_e(f.get('title'))}</b>
          <div style="font-size:.9rem;color:#3d444d">{(f.get('ai') or {}).get('impact') or f.get('impact') or ''}</div>
        </div>
        <div style="text-align:center;min-width:5rem">
          <div style="font-size:1.2rem;font-weight:700;color:{_color((f.get('risk') or {}).get('score',0))}">{_e((f.get('risk') or {}).get('score','—'))}</div>
          <div class="meta">من 100</div>
        </div>
      </div>""" for f in top)

    actions = "".join(
        f"<li><b>{_e(f.get('title'))}</b> — {(f.get('ai') or {}).get('fix') or f.get('fix') or ''}</li>"
        for f in top[:5])

    exc = scan.get("exceptions_applied") or 0
    ooc = (score.get("out_of_control") or 0)
    return f"""
  <div class="hero">
    <div class="risk" style="color:{_color(risk)}">{_fmt(risk)}<small>من 100</small></div>
    <div>
      <div style="font-size:1.15rem;font-weight:600">{_e(score.get('owner_grade') or score.get('grade'))}</div>
      <div style="font-weight:600">درجة خطرك: {_fmt(risk)} من 100 — كل ما زاد الرقم زاد الخطر</div>
      <div class="sub" style="margin:0">الدرجة محسوبة من شدة كل نتيجة × احتمالية استغلالها × أهمية الأصل،
      مدموجة باحتمال مركّب. طريقة الحساب موضّحة في التقرير الفني.</div>
      {_spark(scan.get('trend'))}
    </div>
  </div>
  <div class="cards">{cards}</div>
  {f'<p class="sub">إعدادات بتتحكم فيها الاستضافة (مش مسؤوليتك): <b>{_fmt(score.get("hosting_risk"))} من 100</b> · {score.get("hosting_count",0)} ملاحظة — مش داخلة في درجة خطرك.</p>' if score.get('hosting_risk') is not None else ''}
  {f'<p class="sub">{exc} نتيجة مستثناة بقرار «مخاطرة مقبولة» ساري ومش محسوبة في الدرجة.</p>' if exc else ''}
  {f'<p class="sub">{ooc} ملاحظة خارج سيطرتك (مسؤولية منصة الاستضافة) ومش محسوبة في الدرجة.</p>' if ooc else ''}
  <h2>أهم المخاطر على الأعمال</h2>
  {tops or '<p>مافيش مخاطر تستاهل قرار في نطاق الفحص ده.</p>'}
  <h2>القرارات والتوصيات المطلوبة</h2>
  <ol>{actions or '<li>لا يوجد إجراء عاجل.</li>'}</ol>
  <h2>وضع البنية التحتية والسحابة</h2>
  {_posture_table(scan.get('posture'))}
  <h2>سطح الهجوم (استطلاع سلبي)</h2>
  {_recon_panel(scan.get('recon')) or '<p>مافيش بيانات استطلاع في الفحص ده.</p>'}
  <h2>الالتزام بالمعايير</h2>
  {_compliance_summary(scan.get('compliance_summary')) or '<p>مافيش بنود متأثرة.</p>'}
"""


def _blocks(items, start=1):
    out = []
    for i, x in enumerate(items, start):
        sev = x.get("severity", "info")
        conf = x.get("confidence", "probable")
        bits = []
        if x.get("cve"):
            bits.append("CVE: " + _e(x["cve"]))
        if x.get("cvss") is not None:
            bits.append("CVSS: " + str(x["cvss"]))
        if x.get("epss") is not None:
            bits.append("EPSS: " + str(round(x["epss"] * 100, 1)) + "%")
        if x.get("in_kev"):
            bits.append("في CISA KEV")
        ai_d = x.get("ai") or {}
        ans = ai_d.get("answer") or {}
        refs = "".join(f'<li><a href="{_e(r)}">{_e(r)}</a></li>' for r in (ai_d.get("references") or [])[:5])
        ev = x.get("evidence_record") or {}
        exc = x.get("exception")
        out.append(f"""
    <article class="finding">
      <header>
        <span class="badge" style="background:{BADGE.get(sev,'#57606a')}">{_e(SEVERITY_AR.get(sev,sev))}</span>
        <span class="conf">{_e(CONF_AR.get(conf, conf))}</span>
        <span class="rscore">{_e((x.get('risk') or {}).get('score','—'))}/100</span>
        <span class="pill">{_e(STATUS_AR.get(x.get('status','new'), x.get('status','')))}</span>
        <h3>{i}. {_e(x.get('title'))}</h3>
      </header>
      {('<p class="cve">' + " · ".join(bits) + '</p>') if bits else ''}
      {_compliance_rows(x)}
      {('<div class="verify" style="border-color:#b7791f"><b>خارج سيطرتك:</b> ' + _e(x.get('out_of_control')) + '</div>') if x.get('owner_actionable') is False else ''}
      {f'<div class="verify"><b>مخاطرة مقبولة حتى {_e(_when(exc.get("expires_at")))}</b> — السبب: {_e(exc.get("reason"))}</div>' if exc and exc.get("id") else ''}
      <div class="qa"><b>١) إيه المشكلة؟</b> {_e(ai_d.get('explanation') or x.get('description') or x.get('title'))}</div>
      <div class="qa"><b>٢) فين بالظبط؟</b> <bdi dir="ltr">{_e(ev.get('request',''))}</bdi></div>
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
    return "".join(out)


def _tech_body(scan):
    f_list = scan.get("findings", [])
    owner = [x for x in f_list if x.get("control", "owner") == "owner"]
    hosting = [x for x in f_list if x.get("control") == "hosting"]
    score = scan.get("score") or {}
    split = ""
    if score.get("owner_risk") is not None:
        split = (f"<p class='sub'><b>خطرك: {_fmt(score.get('owner_risk'))} من 100</b> "
                 f"({len(owner)} ملاحظة تقدر تصلحها) · درجة الاستضافة: "
                 f"{_fmt(score.get('hosting_risk'))} من 100 ({score.get('hosting_count', len(hosting))} ملاحظة) "
                 f"— مش مسؤوليتك ومش داخلة في درجة خطرك.</p>")
    return f"""
  {split}
  <h2>ثغرات في موقعك — تقدر تصلحها ({len(owner)})</h2>
  {_blocks(owner) if owner else '<p>مافيش حاجة في كودك أو إعداداتك محتاجة إصلاح في النطاق ده.</p>'}
  <h2>إعدادات بتتحكم فيها الاستضافة ({len(hosting)})</h2>
  {('<p class="sub">دي بتتبعت من السيرفر اللي مستضيف الموقع مش من كودك. الحل الكامل دومين خاص + استضافة تتحكم في الهيدرز.</p>' + _blocks(hosting, len(owner) + 1)) if hosting else '<p>مافيش.</p>'}
  <h2>وضع البنية التحتية والسحابة</h2>
  {_posture_table(scan.get('posture'))}
  <h2>سطح الهجوم (استطلاع سلبي)</h2>
  {_recon_panel(scan.get('recon')) or '<p>مافيش بيانات استطلاع في الفحص ده.</p>'}
  <h2>ربط المعايير (OWASP / ASVS / WSTG / CWE)</h2>
  {_compliance_summary(scan.get('compliance_summary')) or '<p>مافيش بنود متأثرة.</p>'}
"""


def build_report(scan, view="tech") -> str:
    score = scan.get("score", {})
    target = scan.get("url", "")
    risk = score.get("owner_risk") if score.get("owner_risk") is not None else score.get("risk", 0)
    grade = score.get("owner_grade") or score.get("grade", "")
    counts = score.get("owner_counts") or score.get("counts", {})
    eng = scan.get("engine", {})
    title = "تقرير إداري تنفيذي" if view == "exec" else "تقرير تقييم أمني فني"
    body = _exec_body(scan) if view == "exec" else _tech_body(scan)
    cards = "".join(
        f'<div class="card"><span class="num" style="color:{BADGE.get(k,"#57606a")}">{counts.get(k,0)}</span>'
        f'<span class="lbl">{_e(SEVERITY_AR[k])}</span></div>'
        for k in ("critical", "high", "medium", "low", "info"))

    return f"""<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>{_e(title)} — {_e(target)}</title><style>{CSS}</style></head>
<body>
  <h1>{_e(title)}</h1>
  <div class="sub">الهدف: <bdi dir="ltr">{_e(target)}</bdi> · التاريخ: {_e(_when(scan.get('created')))} ·
  نوع الفحص: {_e(scan.get('mode_ar','سلبي'))} · المدة: {_e(scan.get('duration','—'))} ثانية ·
  المنظمة: {_e(scan.get('org_name') or '—')}</div>
  {f'<div class="sub" style="font-weight:600;color:{_color(risk)}">درجة خطرك: {_fmt(risk)} من 100 — كل ما زاد الرقم زاد الخطر ({_e(score.get("owner_grade") or score.get("grade"))})</div>' if view != 'exec' else ''}
  {body if view == 'exec' else ''}
  {f'<div class="cards">{cards}</div>' if view != 'exec' else ''}
  {'' if view == 'exec' else body}
  <div class="legal">
    <b>نطاق الفحص والأدوات:</b> فحص {_e(scan.get('mode_ar','سلبي'))} — محرك {_e(eng.get('engine_version'))}،
    إصدار القواعد {_e(eng.get('rule_version'))}، مصادر المعلومات: {_e('، '.join(eng.get('sources', [])))}.
    طبقة الشرح: {_e(eng.get('ai_provider','—'))}.
    الاختبارات غير المنفذة: الاستغلال الفعلي، الهندسة الاجتماعية، فحص البنية التحتية الداخلية.<br>
    <b>الخصوصية:</b> بيانات الفحص (ردود الموقع والنتائج) بتتبعت لطبقة شرح ذكية على الطبقة المجانية
    من Google Gemini عشان تتشرح بالعربي؛ مفيش بيانات حساب بتتبعت.<br>
    <b>تنبيه قانوني:</b> الفحص النشط وفحص الصلاحيات بيشتغلوا فقط بعد إثبات ملكية النطاق.
    استخدام المنصة على نطاقات مش ملكك ممنوع.
  </div>
</body></html>"""
