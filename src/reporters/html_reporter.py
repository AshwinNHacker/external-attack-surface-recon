"""
HTML Dashboard Reporter
Generates an interactive, visually stunning HTML report.
"""

from typing import Dict, Any, List


class HTMLReporter:
    """Interactive HTML report generator."""

    def generate(self, report: Dict[str, Any], output_path: str) -> str:
        html = self._render(report)
        with open(output_path, "w") as f:
            f.write(html)
        return output_path

    def _render(self, report: Dict[str, Any]) -> str:
        target = report["metadata"]["target"]
        summary = report["executive_summary"]
        findings = report["prioritized_findings"]
        metadata = report["metadata"]

        risk_colors = {
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316", 
            "MEDIUM": "#eab308",
            "LOW": "#22c55e",
            "INFO": "#6b7280"
        }

        findings_html = ""
        for finding in findings:
            severity = finding.get("risk_level", "LOW")
            score = finding.get("risk_score", 0)
            color = risk_colors.get(severity, "#6b7280")
            evidence_list = "\n".join(["<li>" + e + "</li>" for e in finding.get("evidence", [])])
            findings_html += '<div class="finding ' + severity.lower() + '">'
            findings_html += '<div class="finding-header">'
            findings_html += '<div class="finding-title">' + finding.get("title", "Untitled") + '</div>'
            findings_html += '<div class="risk-badge" style="background: ' + color + '20; color: ' + color + '; border: 1px solid ' + color + '40;">'
            findings_html += severity + ' (' + str(score) + '/10)</div></div>'
            findings_html += '<div class="finding-meta">'
            findings_html += '<span>Target: ' + finding.get("target", "N/A") + '</span>'
            findings_html += '<span>Service: ' + finding.get("service", "N/A") + '</span>'
            findings_html += '<span>Category: ' + finding.get("category", "Unknown") + '</span></div>'
            findings_html += '<div class="finding-description">' + finding.get("description", "") + '</div>'
            findings_html += '<div class="risk-bar"><div class="risk-bar-fill" style="width: ' + str(score * 10) + '%; background: ' + color + ';"></div></div>'
            findings_html += '<div class="evidence-box"><div class="evidence-title">Evidence</div><ul>' + evidence_list + '</ul></div>'
            findings_html += '<div class="remediation"><div class="remediation-title">Remediation</div>'
            findings_html += '<p>' + finding.get("remediation", "Investigate and remediate") + '</p></div></div>'

        recs_html = ""
        for rec in report.get("recommendations", []):
            priority = rec.get("priority", "LOW")
            color = risk_colors.get(priority, "#6b7280")
            recs_html += '<div class="timeline-item">'
            recs_html += '<div class="timeline-dot" style="background: ' + color + ';"></div>'
            recs_html += '<div class="timeline-content">'
            recs_html += '<div class="timeline-title">' + rec.get("finding", "") + '</div>'
            recs_html += '<div class="timeline-desc">' + rec.get("action", "") + '</div>'
            recs_html += '<div class="timeline-meta">Timeline: ' + rec.get("timeline", "TBD") + '</div>'
            recs_html += '</div></div>'

        module_rows = ""
        for mod in report.get("module_results", []):
            status_color = "#22c55e" if mod.get("status") == "completed" else "#ef4444"
            module_rows += '<tr>'
            module_rows += '<td>' + mod.get("module", "") + '</td>'
            module_rows += '<td style="color: ' + status_color + '">' + mod.get("status", "") + '</td>'
            module_rows += '<td>' + str(mod.get("findings_count", 0)) + '</td>'
            module_rows += '<td>' + str(round(mod.get("duration", 0), 1)) + 's</td>'
            module_rows += '</tr>'

        overall_color = risk_colors.get(summary["overall_risk_rating"], "#6b7280")
        fs = summary["findings_summary"]
        concerns_html = "\n".join(["<li>" + c + "</li>" for c in summary.get("key_concerns", [])])
        actions_html = "\n".join(["<li>" + a + "</li>" for a in summary.get("immediate_actions", [])])

        css = """
:root { --bg: #0a0e1a; --bg-card: #111827; --bg-elevated: #1f2937; --text: #f3f4f6; --text-muted: #9ca3af; --accent: #3b82f6; --border: rgba(255,255,255,0.05); }
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }
.container { max-width: 1400px; margin: 0 auto; padding: 2rem; }
header { background: linear-gradient(135deg, var(--bg-card) 0%, var(--bg-elevated) 100%); padding: 2rem; border-radius: 16px; margin-bottom: 2rem; border: 1px solid var(--border); }
.header-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem; flex-wrap: wrap; gap: 1rem; }
.logo { font-size: 1.8rem; font-weight: 800; background: linear-gradient(135deg, #3b82f6, #8b5cf6); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
.risk-badge-main { padding: 0.6rem 1.2rem; border-radius: 8px; font-weight: 700; font-size: 0.9rem; text-transform: uppercase; letter-spacing: 1px; background: COLOR20; color: COLOR; border: 1px solid COLOR40; }
.meta-line { color: var(--text-muted); font-size: 0.9rem; }
.meta-line strong { color: var(--text); }
.metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
.metric { background: var(--bg-card); padding: 1.5rem; border-radius: 12px; border: 1px solid var(--border); text-align: center; transition: transform 0.2s; }
.metric:hover { transform: translateY(-4px); }
.metric-value { font-size: 2.5rem; font-weight: 800; margin-bottom: 0.25rem; }
.metric-label { color: var(--text-muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 1px; }
.section { background: var(--bg-card); border-radius: 16px; padding: 2rem; margin-bottom: 2rem; border: 1px solid var(--border); }
.section-title { font-size: 1.3rem; font-weight: 700; margin-bottom: 1.5rem; display: flex; align-items: center; gap: 0.5rem; }
.grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 2rem; }
@media (max-width: 768px) { .grid-2 { grid-template-columns: 1fr; } }
.concern-list { list-style: none; }
.concern-list li { padding: 0.5rem 0; color: var(--text-muted); border-bottom: 1px solid var(--border); }
.concern-list li:last-child { border-bottom: none; }
.concern-list li::before { content: "▸"; color: var(--accent); margin-right: 0.5rem; }
.action-list { list-style: none; }
.action-list li { padding: 0.5rem 0; color: #ef4444; border-bottom: 1px solid var(--border); }
.action-list li:last-child { border-bottom: none; }
.action-list li::before { content: "⚠"; margin-right: 0.5rem; }
.finding { background: var(--bg-elevated); border-radius: 12px; padding: 1.5rem; margin-bottom: 1rem; border-left: 4px solid #6b7280; transition: all 0.2s; }
.finding:hover { background: rgba(255,255,255,0.03); }
.finding.critical { border-left-color: #ef4444; }
.finding.high { border-left-color: #f97316; }
.finding.medium { border-left-color: #eab308; }
.finding.low { border-left-color: #22c55e; }
.finding-header { display: flex; justify-content: space-between; align-items: start; margin-bottom: 0.75rem; flex-wrap: wrap; gap: 0.5rem; }
.finding-title { font-size: 1.1rem; font-weight: 700; flex: 1; }
.risk-badge { padding: 0.3rem 0.8rem; border-radius: 6px; font-size: 0.8rem; font-weight: 700; }
.finding-meta { display: flex; gap: 1.5rem; color: var(--text-muted); font-size: 0.85rem; margin-bottom: 0.75rem; flex-wrap: wrap; }
.finding-description { color: var(--text-muted); margin-bottom: 1rem; }
.risk-bar { width: 100%; height: 6px; background: rgba(255,255,255,0.05); border-radius: 3px; overflow: hidden; margin: 0.75rem 0; }
.risk-bar-fill { height: 100%; border-radius: 3px; transition: width 1s ease; }
.evidence-box { background: rgba(0,0,0,0.2); border-radius: 8px; padding: 1rem; margin: 1rem 0; }
.evidence-title { color: var(--accent); font-weight: 700; font-size: 0.75rem; text-transform: uppercase; margin-bottom: 0.5rem; letter-spacing: 1px; }
.evidence-box ul { list-style: none; }
.evidence-box li { padding: 0.2rem 0; color: var(--text-muted); font-family: "Courier New", monospace; font-size: 0.85rem; }
.evidence-box li::before { content: "›"; color: var(--accent); margin-right: 0.5rem; }
.remediation { background: rgba(34, 197, 94, 0.08); border: 1px solid rgba(34, 197, 94, 0.15); border-radius: 8px; padding: 1rem; margin-top: 1rem; }
.remediation-title { color: #22c55e; font-weight: 700; margin-bottom: 0.5rem; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 1px; }
.remediation p { color: var(--text-muted); font-size: 0.9rem; }
.filter-bar { display: flex; gap: 0.5rem; margin-bottom: 1.5rem; flex-wrap: wrap; }
.filter-btn { background: var(--bg-elevated); border: 1px solid var(--border); color: var(--text-muted); padding: 0.5rem 1rem; border-radius: 6px; cursor: pointer; transition: all 0.2s; font-size: 0.9rem; font-weight: 600; }
.filter-btn:hover, .filter-btn.active { background: var(--accent); color: white; border-color: var(--accent); }
.timeline { position: relative; padding-left: 2rem; }
.timeline::before { content: ""; position: absolute; left: 6px; top: 0; bottom: 0; width: 2px; background: linear-gradient(to bottom, #ef4444, #22c55e); }
.timeline-item { position: relative; padding-bottom: 1.5rem; }
.timeline-dot { position: absolute; left: -1.9rem; top: 0.3rem; width: 14px; height: 14px; border-radius: 50%; border: 3px solid var(--bg); }
.timeline-title { font-weight: 700; margin-bottom: 0.25rem; }
.timeline-desc { color: var(--text-muted); font-size: 0.9rem; margin-bottom: 0.25rem; }
.timeline-meta { color: var(--accent); font-size: 0.8rem; font-weight: 600; }
table { width: 100%; border-collapse: collapse; }
th { text-align: left; padding: 0.75rem; color: var(--text-muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 1px; border-bottom: 2px solid var(--border); }
td { padding: 0.75rem; border-bottom: 1px solid var(--border); color: var(--text-muted); }
tr:hover td { color: var(--text); background: rgba(255,255,255,0.02); }
.footer { text-align: center; padding: 3rem 2rem; color: var(--text-muted); font-size: 0.8rem; border-top: 1px solid var(--border); margin-top: 2rem; }
"""
        css = css.replace("COLOR", overall_color)

        parts = []
        parts.append("<!DOCTYPE html>")
        parts.append("<html lang=en>")
        parts.append("<head>")
        parts.append("<meta charset=UTF-8>")
        parts.append("<meta name=viewport content=width=device-width, initial-scale=1.0>")
        parts.append("<title>EASR Report - " + target + "</title>")
        parts.append("<style>" + css + "</style>")
        parts.append("</head>")
        parts.append("<body>")
        parts.append("<div class=container>")

        parts.append("<header>")
        parts.append("<div class=header-top>")
        parts.append("<div class=logo>EASR Attack Surface Report</div>")
        parts.append("<div class=risk-badge-main>" + summary["overall_risk_rating"] + " RISK</div>")
        parts.append("</div>")
        parts.append("<div class=meta-line>")
        parts.append("<strong>Target:</strong> " + target + " | ")
        parts.append("<strong>Scope:</strong> " + metadata["scope"] + " | ")
        parts.append("<strong>Generated:</strong> " + str(metadata["timestamp"]) + " | ")
        parts.append("<strong>Duration:</strong> " + str(round(metadata["duration"], 1)) + "s")
        parts.append("</div>")
        parts.append("</header>")

        parts.append("<div class=metrics>")
        parts.append("<div class=metric><div class=metric-value style=color:#ef4444;>" + str(fs["critical"]) + "</div><div class=metric-label>Critical</div></div>")
        parts.append("<div class=metric><div class=metric-value style=color:#f97316;>" + str(fs["high"]) + "</div><div class=metric-label>High</div></div>")
        parts.append("<div class=metric><div class=metric-value style=color:#eab308;>" + str(fs["medium"]) + "</div><div class=metric-label>Medium</div></div>")
        parts.append("<div class=metric><div class=metric-value style=color:#22c55e;>" + str(fs["low"]) + "</div><div class=metric-label>Low</div></div>")
        parts.append("<div class=metric><div class=metric-value style=color:#3b82f6;>" + str(fs["total"]) + "</div><div class=metric-label>Total Findings</div></div>")
        parts.append("</div>")

        parts.append("<div class=section>")
        parts.append("<h2 class=section-title>Executive Summary</h2>")
        parts.append("<div class=grid-2>")
        parts.append("<div>")
        parts.append("<h3 style=color:var(--text-muted);font-size:0.8rem;text-transform:uppercase;letter-spacing:1px;margin-bottom:1rem;>Key Concerns</h3>")
        parts.append("<ul class=concern-list>")
        parts.append(concerns_html)
        parts.append("</ul>")
        parts.append("</div>")
        parts.append("<div>")
        parts.append("<h3 style=color:var(--text-muted);font-size:0.8rem;text-transform:uppercase;letter-spacing:1px;margin-bottom:1rem;>Immediate Actions</h3>")
        parts.append("<ul class=action-list>")
        parts.append(actions_html)
        parts.append("</ul>")
        parts.append("</div>")
        parts.append("</div>")
        parts.append("</div>")

        parts.append("<div class=section>")
        parts.append("<h2 class=section-title>Prioritized Findings</h2>")
        parts.append("<div class=filter-bar>")
        parts.append("<button class=\"filter-btn active\" onclick=\"filterFindings('all')\">All (" + str(fs['total']) + ")</button>")
        parts.append("<button class=filter-btn onclick=\"filterFindings('critical')\">Critical</button>")
        parts.append("<button class=filter-btn onclick=\"filterFindings('high')\">High</button>")
        parts.append("<button class=filter-btn onclick=\"filterFindings('medium')\">Medium</button>")
        parts.append("<button class=filter-btn onclick=\"filterFindings('low')\">Low</button>")
        parts.append("</div>")
        parts.append("<div id=findings-container>")
        parts.append(findings_html)
        parts.append("</div>")
        parts.append("</div>")

        parts.append("<div class=section>")
        parts.append("<h2 class=section-title>Remediation Roadmap</h2>")
        parts.append("<div class=timeline>")
        parts.append(recs_html)
        parts.append("</div>")
        parts.append("</div>")

        parts.append("<div class=section>")
        parts.append("<h2 class=section-title>Module Execution Status</h2>")
        parts.append("<table>")
        parts.append("<thead><tr><th>Module</th><th>Status</th><th>Findings</th><th>Duration</th></tr></thead>")
        parts.append("<tbody>")
        parts.append(module_rows)
        parts.append("</tbody>")
        parts.append("</table>")
        parts.append("</div>")

        parts.append("</div>")

        parts.append("<div class=footer>")
        parts.append("<p><strong>Generated by EASR</strong> - External Attack Surface Reconnaissance</p>")
        parts.append("<p>Confidential - For Authorized Security Assessment Only</p>")
        parts.append("</div>")

        parts.append("<script>")
        parts.append("function filterFindings(severity) {")
        parts.append("document.querySelectorAll('.filter-btn').forEach(btn => btn.classList.remove('active'));")
        parts.append("event.target.classList.add('active');")
        parts.append("document.querySelectorAll('.finding').forEach(finding => {")
        parts.append("if (severity === 'all' || finding.classList.contains(severity)) {")
        parts.append("finding.style.display = 'block';")
        parts.append("} else {")
        parts.append("finding.style.display = 'none';")
        parts.append("}")
        parts.append("});")
        parts.append("}")
        parts.append("</script>")

        parts.append("</body>")
        parts.append("</html>")

        return "\n".join(parts)
