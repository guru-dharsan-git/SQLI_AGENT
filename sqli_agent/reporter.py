"""
Report Generator for SQL Injection Detection Agent.
Produces JSON, HTML, and console reports with severity-based scoring.
"""

import json
import os
from datetime import datetime

from .config import AgentConfig
from .utils import (
    log, colored, BOLD, CYAN,
    redact_sensitive, truncate_text
)


class ReportGenerator:
    """Generates comprehensive reports from scan findings."""

    def __init__(self, findings, metadata):
        self.findings = findings
        self.metadata = metadata
        self.report_dir = AgentConfig.REPORT_DIR

    def generate_all(self):
        """Generate all report formats."""
        os.makedirs(self.report_dir, exist_ok=True)

        json_path = self._generate_json()
        html_path = self._generate_html()

        log.info(f"\n{colored('PHASE 5: REPORTS GENERATED', BOLD)}")
        log.info(f"  |== JSON: {colored(json_path, CYAN)}")
        log.info(f"  |== HTML: {colored(html_path, CYAN)}")
        log.info(f"  +={'=' * 50}")

        return {"json": json_path, "html": html_path}

    def _generate_json(self):
        """Generate structured JSON report."""
        report = {
            "report_type": "SQL Injection Vulnerability Assessment",
            "generated_at": datetime.now().isoformat(),
            "metadata": self.metadata,
            "findings": [f.to_dict() for f in self.findings],
            "summary": {
                "total_vulnerabilities": len(self.findings),
                "critical": sum(1 for f in self.findings if f.severity == "CRITICAL"),
                "high": sum(1 for f in self.findings if f.severity == "HIGH"),
                "medium": sum(1 for f in self.findings if f.severity == "MEDIUM"),
                "low": sum(1 for f in self.findings if f.severity == "LOW"),
                "risk_score": self._calculate_risk_score(),
            }
        }

        path = os.path.join(self.report_dir, "sqli_report.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        return path

    def _generate_html(self):
        """Generate rich HTML report with dashboard-style layout."""
        critical = sum(1 for f in self.findings if f.severity == "CRITICAL")
        high = sum(1 for f in self.findings if f.severity == "HIGH")
        medium = sum(1 for f in self.findings if f.severity == "MEDIUM")
        low = sum(1 for f in self.findings if f.severity == "LOW")
        risk_score = self._calculate_risk_score()

        findings_html = ""
        for i, f in enumerate(self.findings, 1):
            sev_class = f.severity.lower()
            payload = redact_sensitive(truncate_text(str(f.payload), 800))
            evidence = redact_sensitive(truncate_text(f.evidence, 1400))
            reasoning = redact_sensitive(truncate_text(f.reasoning, 1400))
            evidence_cited = ", ".join(f.evidence_cited)
            action = redact_sensitive(
                truncate_text(f.classification_action, 300)
            )
            findings_html += f"""
            <div class="finding-card {sev_class}" id="finding-{i}">
                <div class="finding-header">
                    <div class="finding-title">
                        <span class="finding-number">#{i}</span>
                        <h3>{self._escape_html(f.vuln_type.replace('_', ' ').title())}</h3>
                    </div>
                    <div class="finding-badges">
                        <span class="severity-badge {sev_class}">{f.severity}</span>
                        <span class="cvss-badge">Verdict: {self._escape_html(f.status.upper())}</span>
                        <span class="cvss-badge">CVSS: {f.cvss}</span>
                        <span class="cvss-badge">Confidence: {self._escape_html(f.confidence)}</span>
                        <span class="cvss-badge">{self._escape_html(f.classification_model)}</span>
                    </div>
                </div>
                <div class="finding-body">
                    <div class="finding-meta">
                        <div class="meta-item">
                            <span class="meta-label">Endpoint</span>
                            <code>{self._escape_html(f.endpoint)}</code>
                        </div>
                        <div class="meta-item">
                            <span class="meta-label">Method</span>
                            <code>{f.method}</code>
                        </div>
                    </div>
                    <div class="finding-section">
                        <h4>Description</h4>
                        <p>{self._escape_html(f.description)}</p>
                    </div>
                    <div class="finding-section">
                        <h4>Gemini Decision Output</h4>
                        <div class="finding-meta">
                            <div class="meta-item">
                                <span class="meta-label">Verdict</span>
                                <code>{self._escape_html(f.status)}</code>
                            </div>
                            <div class="meta-item">
                                <span class="meta-label">Confidence</span>
                                <code>{self._escape_html(f.confidence)}</code>
                            </div>
                            <div class="meta-item">
                                <span class="meta-label">Provider</span>
                                <code>{self._escape_html(f.classification_provider)}</code>
                            </div>
                            <div class="meta-item">
                                <span class="meta-label">Model</span>
                                <code>{self._escape_html(f.classification_model)}</code>
                            </div>
                        </div>
                    </div>
                    <div class="finding-section">
                        <h4>Gemini Reasoning</h4>
                        <p>{self._escape_html(reasoning)}</p>
                    </div>
                    <div class="finding-section">
                        <h4>Evidence Cited by LLM</h4>
                        <p>{self._escape_html(evidence_cited)}</p>
                    </div>
                    <div class="finding-section">
                        <h4>Workflow Action Selected</h4>
                        <p>{self._escape_html(action)}</p>
                    </div>
                    <div class="finding-section">
                        <h4>Payload</h4>
                        <pre class="payload-block"><code>{self._escape_html(payload)}</code></pre>
                    </div>
                    <div class="finding-section">
                        <h4>Evidence</h4>
                        <pre class="evidence-block"><code>{self._escape_html(evidence)}</code></pre>
                    </div>
                    <div class="finding-section remediation">
                        <h4>Remediation</h4>
                        <p>{self._escape_html(f.remediation)}</p>
                    </div>
                </div>
            </div>
            """

        discovery = self.metadata.get("discovery", {})
        endpoint_rows = ""
        for ep in discovery.get("endpoints", [])[:80]:
            inputs = (
                ep.get("params", [])
                + ep.get("body_fields", [])
                + ep.get("form_fields", [])
                + ep.get("path_fields", [])
            )
            endpoint_rows += f"""
                <tr>
                    <td><code>{self._escape_html(ep.get('method', ''))}</code></td>
                    <td><code>{self._escape_html(ep.get('display_path', ep.get('path', '')))}</code></td>
                    <td>{self._escape_html(ep.get('source', ''))}</td>
                    <td>{self._escape_html(', '.join(inputs))}</td>
                </tr>
            """

        skipped_rows = ""
        for skipped in self.metadata.get("skipped_probes", [])[:80]:
            skipped_rows += f"""
                <tr>
                    <td>{self._escape_html(skipped.get('detector', skipped.get('source', 'scanner')))}</td>
                    <td><code>{self._escape_html(skipped.get('method', '') or '')}</code></td>
                    <td><code>{self._escape_html(skipped.get('endpoint', '') or '')}</code></td>
                    <td>{self._escape_html(skipped.get('reason', ''))}</td>
                </tr>
            """

        inventory_html = f"""
        <div class="inventory-section">
            <div class="section-title-row">
                <h2>Endpoint Inventory</h2>
                <span>{len(discovery.get('endpoints', []))} discovered</span>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr><th>Method</th><th>Endpoint</th><th>Source</th><th>Inputs</th></tr>
                    </thead>
                    <tbody>{endpoint_rows or '<tr><td colspan="4">No endpoint inventory recorded.</td></tr>'}</tbody>
                </table>
            </div>
        </div>

        <div class="inventory-section">
            <div class="section-title-row">
                <h2>Probe Coverage</h2>
                <span>{len(self.metadata.get('tested_vectors', []))} tested vectors</span>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr><th>Detector</th><th>Method</th><th>Endpoint</th><th>Reason</th></tr>
                    </thead>
                    <tbody>{skipped_rows or '<tr><td colspan="4">No probes were skipped.</td></tr>'}</tbody>
                </table>
            </div>
        </div>
        """

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SQL Injection Vulnerability Report</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg-primary: #0a0e1a;
            --bg-secondary: #111827;
            --bg-card: #1a1f35;
            --bg-card-hover: #222842;
            --border: #2a3050;
            --text-primary: #e2e8f0;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            --accent: #6366f1;
            --accent-glow: rgba(99, 102, 241, 0.3);
            --critical: #ef4444;
            --critical-bg: rgba(239, 68, 68, 0.1);
            --critical-border: rgba(239, 68, 68, 0.3);
            --high: #f59e0b;
            --high-bg: rgba(245, 158, 11, 0.1);
            --high-border: rgba(245, 158, 11, 0.3);
            --medium: #f97316;
            --medium-bg: rgba(249, 115, 22, 0.1);
            --medium-border: rgba(249, 115, 22, 0.3);
            --low: #06b6d4;
            --low-bg: rgba(6, 182, 212, 0.1);
            --low-border: rgba(6, 182, 212, 0.3);
            --success: #10b981;
            --gradient-1: linear-gradient(135deg, #6366f1, #8b5cf6);
            --gradient-2: linear-gradient(135deg, #ef4444, #f97316);
        }}

        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Inter', -apple-system, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            min-height: 100vh;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 2rem;
        }}

        /* Header */
        .report-header {{
            text-align: center;
            padding: 3rem 2rem;
            background: linear-gradient(180deg, rgba(99, 102, 241, 0.08), transparent);
            border-bottom: 1px solid var(--border);
            margin-bottom: 2rem;
        }}

        .report-header h1 {{
            font-size: 2.5rem;
            font-weight: 800;
            background: var(--gradient-1);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            margin-bottom: 0.5rem;
            letter-spacing: -0.02em;
        }}

        .report-header .subtitle {{
            color: var(--text-secondary);
            font-size: 1.1rem;
            font-weight: 400;
        }}

        .report-header .scan-info {{
            display: flex;
            justify-content: center;
            gap: 2rem;
            margin-top: 1.5rem;
            flex-wrap: wrap;
        }}

        .report-header .scan-info span {{
            color: var(--text-muted);
            font-size: 0.875rem;
        }}

        .report-header .scan-info code {{
            color: var(--accent);
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.875rem;
        }}

        /* Stats Grid */
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }}

        .stat-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 1.5rem;
            text-align: center;
            transition: all 0.3s ease;
        }}

        .stat-card:hover {{
            transform: translateY(-2px);
            border-color: var(--accent);
            box-shadow: 0 8px 30px var(--accent-glow);
        }}

        .stat-card .stat-value {{
            font-size: 2.5rem;
            font-weight: 800;
            line-height: 1;
            margin-bottom: 0.25rem;
        }}

        .stat-card .stat-label {{
            color: var(--text-muted);
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            font-weight: 600;
        }}

        .stat-card.critical .stat-value {{ color: var(--critical); }}
        .stat-card.high .stat-value {{ color: var(--high); }}
        .stat-card.medium .stat-value {{ color: var(--medium); }}
        .stat-card.low .stat-value {{ color: var(--low); }}
        .stat-card.total .stat-value {{
            background: var(--gradient-2);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }}

        /* Risk Score */
        .risk-section {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 2rem;
            margin-bottom: 2rem;
            text-align: center;
        }}

        .risk-score {{
            font-size: 4rem;
            font-weight: 800;
            margin: 1rem 0;
        }}

        .risk-score.critical {{ color: var(--critical); }}
        .risk-score.high {{ color: var(--high); }}
        .risk-score.medium {{ color: var(--medium); }}
        .risk-score.low {{ color: var(--success); }}

        .risk-bar {{
            height: 8px;
            background: var(--bg-secondary);
            border-radius: 4px;
            overflow: hidden;
            margin: 1rem auto;
            max-width: 400px;
        }}

        .risk-bar-fill {{
            height: 100%;
            border-radius: 4px;
            transition: width 1s ease;
        }}

        /* Inventory */
        .inventory-section {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 1.25rem;
            margin-bottom: 1.5rem;
        }}

        .section-title-row {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 1rem;
            margin-bottom: 1rem;
        }}

        .section-title-row h2 {{
            font-size: 1.1rem;
        }}

        .section-title-row span {{
            color: var(--text-muted);
            font-size: 0.85rem;
        }}

        .table-wrap {{
            overflow-x: auto;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 0.85rem;
        }}

        th, td {{
            padding: 0.65rem 0.75rem;
            border-bottom: 1px solid var(--border);
            text-align: left;
            vertical-align: top;
        }}

        th {{
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.05em;
            font-size: 0.72rem;
        }}

        td {{
            color: var(--text-secondary);
        }}

        /* Findings */
        .findings-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1.5rem;
        }}

        .findings-header h2 {{
            font-size: 1.5rem;
            font-weight: 700;
        }}

        .finding-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            margin-bottom: 1rem;
            overflow: hidden;
            transition: all 0.3s ease;
        }}

        .finding-card:hover {{
            transform: translateY(-1px);
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
        }}

        .finding-card.critical {{ border-left: 4px solid var(--critical); }}
        .finding-card.high {{ border-left: 4px solid var(--high); }}
        .finding-card.medium {{ border-left: 4px solid var(--medium); }}
        .finding-card.low {{ border-left: 4px solid var(--low); }}

        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 1.25rem 1.5rem;
            cursor: pointer;
            user-select: none;
        }}

        .finding-title {{
            display: flex;
            align-items: center;
            gap: 0.75rem;
        }}

        .finding-number {{
            color: var(--text-muted);
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.875rem;
        }}

        .finding-title h3 {{
            font-size: 1.05rem;
            font-weight: 600;
        }}

        .finding-badges {{
            display: flex;
            gap: 0.5rem;
            align-items: center;
        }}

        .severity-badge {{
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            font-size: 0.75rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}

        .severity-badge.critical {{ background: var(--critical-bg); color: var(--critical); border: 1px solid var(--critical-border); }}
        .severity-badge.high {{ background: var(--high-bg); color: var(--high); border: 1px solid var(--high-border); }}
        .severity-badge.medium {{ background: var(--medium-bg); color: var(--medium); border: 1px solid var(--medium-border); }}
        .severity-badge.low {{ background: var(--low-bg); color: var(--low); border: 1px solid var(--low-border); }}

        .cvss-badge {{
            padding: 0.25rem 0.6rem;
            border-radius: 6px;
            font-size: 0.75rem;
            font-weight: 600;
            font-family: 'JetBrains Mono', monospace;
            background: var(--bg-secondary);
            color: var(--text-secondary);
            border: 1px solid var(--border);
        }}

        .finding-body {{
            padding: 0 1.5rem 1.5rem;
            border-top: 1px solid var(--border);
        }}

        .finding-meta {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            padding: 1rem 0;
        }}

        .meta-item {{
            display: flex;
            flex-direction: column;
            gap: 0.25rem;
        }}

        .meta-label {{
            color: var(--text-muted);
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            font-weight: 600;
        }}

        .meta-item code {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.875rem;
            color: var(--accent);
        }}

        .finding-section {{
            margin-top: 1rem;
        }}

        .finding-section h4 {{
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            margin-bottom: 0.5rem;
            font-weight: 600;
        }}

        .finding-section p {{
            color: var(--text-secondary);
            font-size: 0.925rem;
        }}

        .payload-block, .evidence-block {{
            background: var(--bg-primary);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1rem;
            overflow-x: auto;
            font-size: 0.85rem;
            line-height: 1.5;
        }}

        .payload-block code, .evidence-block code {{
            font-family: 'JetBrains Mono', monospace;
            color: var(--text-primary);
            white-space: pre-wrap;
            word-break: break-all;
        }}

        .payload-block {{ border-left: 3px solid var(--critical); }}
        .evidence-block {{ border-left: 3px solid var(--accent); }}

        .remediation {{
            background: rgba(16, 185, 129, 0.05);
            border: 1px solid rgba(16, 185, 129, 0.2);
            border-radius: 8px;
            padding: 1rem;
        }}

        .remediation h4 {{ color: var(--success); }}
        .remediation p {{ color: var(--text-secondary); }}

        /* Footer */
        .report-footer {{
            text-align: center;
            padding: 2rem;
            margin-top: 3rem;
            border-top: 1px solid var(--border);
            color: var(--text-muted);
            font-size: 0.875rem;
        }}

        @media (max-width: 768px) {{
            .container {{ padding: 1rem; }}
            .report-header h1 {{ font-size: 1.75rem; }}
            .stats-grid {{ grid-template-columns: repeat(2, 1fr); }}
            .finding-header {{ flex-direction: column; gap: 0.75rem; }}
        }}
    </style>
</head>
<body>
    <div class="report-header">
        <h1>SQL Injection Vulnerability Report</h1>
        <p class="subtitle">Automated Assessment by SQLi Detection Agent v1.0</p>
        <div class="scan-info">
            <span>Target: <code>{self._escape_html(self.metadata.get('target', 'N/A'))}</code></span>
            <span>Status: <code>{self._escape_html(self.metadata.get('scan_status', 'unknown'))}</code></span>
            <span>Discovery: <code>{self._escape_html(self.metadata.get('discovery_strategy', 'dynamic'))}</code></span>
            <span>LLM: <code>{self._escape_html(self.metadata.get('llm_model', 'N/A'))}</code></span>
            <span>LLM decisions: <code>{self.metadata.get('llm_classification_calls', 0)}</code></span>
            <span>Date: <code>{datetime.now().strftime('%Y-%m-%d %H:%M')}</code></span>
            <span>Endpoints: <code>{self.metadata.get('total_endpoints', 0)}</code></span>
            <span>Payloads: <code>{self.metadata.get('total_payloads', 0)}</code></span>
        </div>
    </div>

    <div class="container">
        <!-- Risk Score -->
        <div class="risk-section">
            <h2>Overall Risk Score</h2>
            <div class="risk-score {self._risk_class(risk_score)}">{risk_score}/100</div>
            <div class="risk-bar">
                <div class="risk-bar-fill" style="width: {risk_score}%; background: {self._risk_gradient(risk_score)};"></div>
            </div>
            <p style="color: var(--text-muted); margin-top: 0.5rem;">
                {self._risk_description(risk_score)}
            </p>
        </div>

        <!-- Stats -->
        <div class="stats-grid">
            <div class="stat-card total">
                <div class="stat-value">{len(self.findings)}</div>
                <div class="stat-label">Total Findings</div>
            </div>
            <div class="stat-card critical">
                <div class="stat-value">{critical}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card high">
                <div class="stat-value">{high}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card medium">
                <div class="stat-value">{medium}</div>
                <div class="stat-label">Medium</div>
            </div>
        </div>

        {inventory_html}

        <!-- Findings -->
        <div class="findings-header">
            <h2>Detailed Findings</h2>
        </div>

        {findings_html}

        <div class="report-footer">
            <p>Generated by SQLi Detection Agent v1.0 -
            {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            <p style="margin-top: 0.5rem;">
                This report is for authorized security testing only.
            </p>
        </div>
    </div>

    <script>
        // Toggle finding details on click
        document.querySelectorAll('.finding-header').forEach(header => {{
            header.addEventListener('click', () => {{
                const body = header.nextElementSibling;
                body.style.display = body.style.display === 'none' ? 'block' : 'none';
            }});
        }});
    </script>
</body>
</html>"""

        path = os.path.join(self.report_dir, "sqli_report.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        return path

    def _calculate_risk_score(self):
        """Calculate overall risk score (0-100)."""
        if not self.findings:
            return 0

        weights = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
        total = sum(weights.get(f.severity, 0) for f in self.findings)
        return min(100, total)

    def _risk_class(self, score):
        if score >= 75:
            return "critical"
        if score >= 50:
            return "high"
        if score >= 25:
            return "medium"
        return "low"

    def _risk_gradient(self, score):
        if score >= 75:
            return "linear-gradient(90deg, #ef4444, #f97316)"
        if score >= 50:
            return "linear-gradient(90deg, #f59e0b, #ef4444)"
        if score >= 25:
            return "linear-gradient(90deg, #f97316, #f59e0b)"
        return "linear-gradient(90deg, #10b981, #06b6d4)"

    def _risk_description(self, score):
        if score >= 75:
            return "CRITICAL RISK - Immediate remediation required. Multiple severe injection vulnerabilities detected."
        if score >= 50:
            return "HIGH RISK - Significant vulnerabilities found. Prioritize remediation."
        if score >= 25:
            return "MEDIUM RISK - Some vulnerabilities present. Address before production deployment."
        return "LOW RISK - Minor issues found. Review recommendations."

    @staticmethod
    def _escape_html(text):
        """Escape HTML special characters."""
        return (str(text)
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;")
                .replace("'", "&#x27;"))
