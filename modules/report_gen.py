"""
modules/report_gen.py
Generates a detailed HTML gap analysis report.
"""

import os
import json
from datetime import datetime


def _severity_badge(sev):
    colors = {
        "CRITICAL": "#f85149", "HIGH": "#d29922",
        "MEDIUM"  : "#58a6ff", "LOW" : "#3fb950",
    }
    c = colors.get(sev, "#8b949e")
    return f'<span style="background:{c};color:#000;padding:2px 8px;border-radius:3px;font-size:0.75rem;font-weight:700">{sev}</span>'


def _risk_color(rating):
    return {
        "CRITICAL": "#f85149", "HIGH": "#d29922",
        "MEDIUM"  : "#58a6ff", "LOW" : "#3fb950",
    }.get(rating, "#8b949e")


def generate_report(results, session_dir):
    cve_id     = results.get("cve_id", "")
    banner_in  = results.get("banner_input", "")
    cve        = results.get("cve_data", {})
    banner     = results.get("banner_match", {})
    exploit    = results.get("exploitability", {})
    detection  = results.get("detection", [])
    gaps       = results.get("gap_analysis", {})
    ts         = results.get("timestamp", datetime.now().strftime("%Y%m%d_%H%M%S"))

    title = cve_id or banner.get("product", "Banner Analysis")

    # ── CVE Info Section ─────────────────────────────────────────────────────
    if cve.get("cve_id"):
        refs_html = "".join(
            f'<li><a href="{r["url"]}" target="_blank">{r["url"][:80]}</a> '
            f'<span class="tag">{", ".join(r.get("tags",[]))}</span></li>'
            for r in cve.get("references", [])[:8]
        )
        cve_section = f"""
        <section>
          <h2>📋 CVE Details — {cve['cve_id']}</h2>
          <table class="kv">
            <tr><th>Description</th><td>{cve.get('description','N/A')}</td></tr>
            <tr><th>CVSS Score</th>
                <td><span style="color:{_risk_color(cve.get('cvss_severity',''))};font-weight:700;font-size:1.2rem">
                {cve.get('cvss_score','N/A')}</span> ({cve.get('cvss_severity','N/A')}) — {cve.get('cvss_version','')}</td></tr>
            <tr><th>CVSS Vector</th><td><code>{cve.get('cvss_vector','N/A')}</code></td></tr>
            <tr><th>CWE</th><td>{', '.join(cve.get('cwe',[])) or 'N/A'}</td></tr>
            <tr><th>Published</th><td>{cve.get('published','N/A')}</td></tr>
            <tr><th>Modified</th><td>{cve.get('modified','N/A')}</td></tr>
            <tr><th>Affected CPEs</th><td>{len(cve.get('cpe',[]))} entries</td></tr>
          </table>
          <h3 style="margin-top:1rem">References</h3>
          <ul class="refs">{refs_html or '<li>None</li>'}</ul>
        </section>"""
    else:
        cve_section = ""

    # ── Banner Section ────────────────────────────────────────────────────────
    if banner_in:
        cve_list = ", ".join(banner.get("matched_cves", [])) or "None found"
        banner_section = f"""
        <section>
          <h2>🔍 Banner Analysis</h2>
          <table class="kv">
            <tr><th>Raw Banner</th><td><code>{banner_in}</code></td></tr>
            <tr><th>Product</th><td>{banner.get('product','Unknown')}</td></tr>
            <tr><th>Version</th><td>{banner.get('version','')}</td></tr>
            <tr><th>Match Type</th><td>{banner.get('match_type','none')}</td></tr>
            <tr><th>Matched CVEs</th><td><strong style="color:#f85149">{cve_list}</strong></td></tr>
          </table>
        </section>"""
    else:
        banner_section = ""

    # ── Exploitability Section ────────────────────────────────────────────────
    def check(val):
        if val is None:
            return '<span style="color:#d29922">? Unknown (lookup failed)</span>'
        return '<span style="color:#f85149;font-weight:700">✔ YES</span>' if val else '<span style="color:#3fb950">✘ No</span>'

    kev_detail = exploit.get("cisa_kev_detail", {})
    kev_extra  = ""
    if kev_detail.get("found"):
        kev_extra = f"""
        <tr><th>KEV Entry</th><td>{kev_detail.get('vuln_name','')} — 
        Due: {kev_detail.get('due_date','')} | Added: {kev_detail.get('date_added','')}</td></tr>"""

    exp_section = f"""
    <section>
      <h2>⚡ Exploitability Signals</h2>
      <table class="kv">
        <tr><th>Exploit-DB</th><td>{check(exploit.get('exploit_db'))}</td></tr>
        <tr><th>Metasploit Module</th><td>{check(exploit.get('metasploit'))}</td></tr>
        <tr><th>Public PoC (GitHub)</th><td>{check(exploit.get('poc_github'))}</td></tr>
        <tr><th>CISA KEV</th><td>{check(exploit.get('cisa_kev'))}</td></tr>
        {kev_extra}
        <tr><th>Overall Risk</th>
            <td><span style="color:{_risk_color(exploit.get('risk_rating',''))};font-size:1.3rem;font-weight:700">
            {exploit.get('risk_rating','UNKNOWN')}</span></td></tr>
      </table>
    </section>"""

    # ── Detection Tests Section ───────────────────────────────────────────────
    if detection:
        det_rows = ""
        for t in detection:
            detected    = t.get("detected", False)
            evasion     = t.get("evasion_possible", False)
            status_html = ('<span style="color:#3fb950;font-weight:700">✔ DETECTED</span>' if detected
                           else '<span style="color:#f85149;font-weight:700">✘ NOT DETECTED</span>')
            evade_html  = ('<span style="color:#d29922"> ⚠ Bypass possible</span>' if evasion else "")
            bypass_list = ""
            for b in t.get("bypass_variants", []):
                bc = "🔴" if not b["detected"] else "🟢"
                bypass_list += f'<li>{bc} <code>{b["payload"][:60]}</code></li>'
            if bypass_list:
                bypass_list = f"<ul style='margin:0.3rem 0 0 1rem;font-size:0.8rem'>{bypass_list}</ul>"
            det_rows += f"""
            <tr>
              <td>{t['cve_id']}</td>
              <td>{t['test_name']}</td>
              <td><code style="font-size:0.75rem">{t['payload'][:60]}</code></td>
              <td>{t['protocol']}</td>
              <td><code style="font-size:0.7rem">{t.get('mitre_technique','')}</code></td>
              <td>{status_html}{evade_html}{bypass_list}</td>
            </tr>"""
        det_section = f"""
        <section>
          <h2>🛡️ Detection Test Results</h2>
          <table>
            <thead><tr>
              <th>CVE</th><th>Test</th><th>Payload</th>
              <th>Proto</th><th>MITRE</th><th>Result</th>
            </tr></thead>
            <tbody>{det_rows}</tbody>
          </table>
        </section>"""
    else:
        det_section = "<section><h2>🛡️ Detection Tests</h2><p class='muted'>--test-detection not run.</p></section>"

    # ── Gap Analysis Section ──────────────────────────────────────────────────
    gap_rows  = ""
    all_gaps  = gaps.get("gaps", [])
    for g in all_gaps:
        gap_rows += f"""
        <tr>
          <td>{_severity_badge(g.get('severity',''))}</td>
          <td><strong>{g.get('title','')}</strong><br>
              <span style="color:#8b949e;font-size:0.85rem">{g.get('description','')}</span></td>
          <td style="color:#58a6ff;font-size:0.85rem">{g.get('remediation','')}</td>
        </tr>"""

    coverage = gaps.get("detection_coverage_pct", 0)
    bar_fill = int(coverage)
    gap_section = f"""
    <section>
      <h2>🔎 Detection Gap Analysis</h2>
      <div class="coverage-bar">
        <div class="coverage-label">Detection Coverage</div>
        <div class="bar-outer">
          <div class="bar-inner" style="width:{bar_fill}%;background:{_risk_color(
            'LOW' if coverage>=80 else 'MEDIUM' if coverage>=50 else 'HIGH')}"></div>
        </div>
        <div class="coverage-pct">{coverage:.0f}%</div>
      </div>
      <p style="color:#8b949e;margin:0.5rem 0 1.5rem">{gaps.get('summary','')}</p>
      {'<table><thead><tr><th width="100">Severity</th><th>Gap</th><th>Remediation</th></tr></thead><tbody>' + gap_rows + '</tbody></table>' if all_gaps else '<p class="muted">No gaps detected.</p>'}
    </section>"""

    # ── Snort Rules ───────────────────────────────────────────────────────────
    rules_path = os.path.join(session_dir, "detection_rules.rules")
    rules_html = ""
    if os.path.isfile(rules_path):
        with open(rules_path) as f:
            rules_content = f.read()
        rules_html = f"""
        <section>
          <h2>📝 Generated Snort/Suricata Rules</h2>
          <pre style="background:#161b22;padding:1rem;border-radius:6px;
               border:1px solid #30363d;overflow-x:auto;font-size:0.78rem;
               color:#e6edf3">{rules_content}</pre>
        </section>"""

    # ── Full HTML ─────────────────────────────────────────────────────────────
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>vuln-validator — {title}</title>
<style>
  :root {{
    --bg:#0d1117;--surface:#161b22;--border:#30363d;
    --text:#c9d1d9;--muted:#8b949e;--accent:#58a6ff;
  }}
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:var(--bg);color:var(--text);font-family:'Courier New',monospace;padding:2rem;max-width:1200px;margin:0 auto}}
  header{{border-bottom:1px solid var(--border);padding-bottom:1.5rem;margin-bottom:2rem}}
  header h1{{font-size:1.5rem;color:var(--accent)}}
  header p{{color:var(--muted);font-size:0.85rem;margin-top:0.3rem}}
  .meta{{display:flex;gap:1rem;flex-wrap:wrap;margin-top:1rem}}
  .meta span{{background:var(--surface);border:1px solid var(--border);
              padding:0.3rem 0.7rem;border-radius:4px;font-size:0.8rem}}
  section{{margin-bottom:2.5rem}}
  h2{{font-size:1.05rem;color:var(--accent);margin-bottom:1rem;
       padding-bottom:0.4rem;border-bottom:1px solid var(--border)}}
  h3{{font-size:0.9rem;color:var(--muted);margin:0.8rem 0 0.4rem}}
  table{{width:100%;border-collapse:collapse;font-size:0.82rem}}
  th{{background:var(--surface);color:var(--muted);text-align:left;
       padding:0.5rem 0.8rem;border:1px solid var(--border);font-weight:normal}}
  td{{padding:0.45rem 0.8rem;border:1px solid var(--border);vertical-align:top}}
  tr:nth-child(even) td{{background:#0d1117}}
  tr:nth-child(odd) td{{background:#161b22}}
  table.kv th{{width:160px;white-space:nowrap}}
  a{{color:var(--accent);text-decoration:none}}
  a:hover{{text-decoration:underline}}
  code{{background:#161b22;padding:1px 5px;border-radius:3px;font-size:0.82rem}}
  .muted{{color:var(--muted);font-style:italic}}
  .tag{{color:var(--muted);font-size:0.75rem}}
  ul.refs{{list-style:none;padding:0}}
  ul.refs li{{padding:0.3rem 0;border-bottom:1px solid var(--border);font-size:0.82rem}}
  .coverage-bar{{display:flex;align-items:center;gap:1rem;margin:0.5rem 0 0.8rem}}
  .coverage-label{{font-size:0.85rem;color:var(--muted);min-width:150px}}
  .bar-outer{{flex:1;background:var(--surface);border-radius:4px;height:14px;
              border:1px solid var(--border);overflow:hidden}}
  .bar-inner{{height:100%;border-radius:4px;transition:width .3s}}
  .coverage-pct{{font-size:1rem;font-weight:700;min-width:45px}}
  footer{{color:var(--muted);font-size:0.75rem;margin-top:3rem;
          border-top:1px solid var(--border);padding-top:1rem}}
</style>
</head>
<body>
<header>
  <h1>🔐 vuln-validator — Gap Analysis Report</h1>
  <p>github.com/manikrishna-achanta</p>
  <div class="meta">
    <span>🎯 {title}</span>
    <span>📅 {ts}</span>
    <span>⚡ Risk: <strong style="color:{_risk_color(exploit.get('risk_rating',''))}">{exploit.get('risk_rating','N/A')}</strong></span>
    <span>🔎 Gaps: {gaps.get('total_gaps',0)}</span>
    <span>🛡️ Coverage: {gaps.get('detection_coverage_pct',0):.0f}%</span>
  </div>
</header>

{cve_section}
{banner_section}
{exp_section}
{det_section}
{gap_section}
{rules_html}

<footer>Generated by vuln-validator | github.com/manikrishna-achanta | {ts}</footer>
</body>
</html>"""

    report_path = os.path.join(session_dir, f"gap_report_{title.replace('-','_')}.html")
    with open(report_path, "w") as f:
        f.write(html)
    return report_path
