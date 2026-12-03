"""Generate a printable report of PyCheck's static-analysis results."""

import html
import json
from typing import Dict, Any, Optional
from pycheck import __version__
from pycheck.rules import ALL_RULES


def generate_html_static_analysis_report(cert: Dict[str, Any], firm_name: Optional[str] = None, watermark: Optional[str] = None) -> str:
    """Generate a printable HTML report for a PyCheck scan."""
    is_clean = cert.get("audit_status") == "NO_ERROR_OR_WARNING_FINDINGS"
    warning_only = cert.get("audit_status") == "WARNING_FINDINGS_DETECTED"
    info_only = cert.get("audit_status") == "INFO_FINDINGS_DETECTED"
    unverifiable = str(cert.get("audit_status", "")).startswith("UNVERIFIABLE")
    cert_id = html.escape(str(cert.get("report_id", "REPORT-UNASSIGNED")), quote=True)
    timestamp = html.escape(str(cert.get("timestamp_utc", "")), quote=True)
    commit = html.escape(str(cert.get("git_commit", "N/A")), quote=True)
    branch = html.escape(str(cert.get("git_branch", "N/A")), quote=True)
    scanned_count = cert.get("scanned_files_count", 0)
    unscanned_count = cert.get("unscanned_local_imports_count", 0)
    total_errors = cert.get("total_errors", 0)
    total_warnings = cert.get("total_warnings", 0)
    digest = html.escape(str(cert.get("sha256_report_digest", "")), quote=True)

    if is_clean:
        status_badge = "NO ERROR OR WARNING FINDINGS"
        badge_bg, badge_border, badge_color = "rgba(34, 197, 94, 0.15)", "#22c55e", "#4ade80"
    elif warning_only:
        status_badge = f"WARNINGS DETECTED • {total_warnings} WARNINGS"
        badge_bg, badge_border, badge_color = "rgba(245, 158, 11, 0.15)", "#f59e0b", "#b45309"
    elif info_only:
        status_badge = f"INFORMATIONAL FINDINGS • {cert.get('total_infos', 0)}"
        badge_bg, badge_border, badge_color = "rgba(59, 130, 246, 0.12)", "#3b82f6", "#1d4ed8"
    elif unverifiable:
        status_badge = "SCAN UNVERIFIABLE"
        badge_bg, badge_border, badge_color = "rgba(245, 158, 11, 0.15)", "#f59e0b", "#b45309"
    else:
        status_badge = f"FINDINGS DETECTED • {total_errors} ERRORS"
        badge_bg, badge_border, badge_color = "rgba(239, 68, 68, 0.15)", "#ef4444", "#f87171"

    firm_display = html.escape(str(firm_name), quote=True) if firm_name else "Unspecified project"

    category_findings = cert.get("category_findings", {})
    t_status = "No matching error findings" if category_findings.get("temporal", {}).get("error_count", 0) == 0 else "Error findings detected"
    f_status = "No matching error findings" if category_findings.get("data_flow", {}).get("error_count", 0) == 0 else "Error findings detected"
    c_status = "No matching error findings" if category_findings.get("causal", {}).get("error_count", 0) == 0 else "Error findings detected"
    u_status = "No matching error findings" if category_findings.get("uncertainty", {}).get("error_count", 0) == 0 else "Error findings detected"
    d_status = "No matching error findings" if category_findings.get("data_quality", {}).get("error_count", 0) == 0 else "Error findings detected"

    html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>PyCheck Static Analysis Report — {cert_id}</title>
  <style>
    @page {{
      size: A4 portrait;
      margin: 15mm 20mm 15mm 20mm;
    }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      color: #0f172a;
      background: #f8fafc;
      margin: 0;
      padding: 2rem 1rem;
    }}
    .cert-sheet {{
      max-width: 820px;
      margin: 0 auto;
      background: #ffffff;
      border: 1px solid #cbd5e1;
      border-radius: 12px;
      padding: 3rem 3.5rem;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.08);
      position: relative;
    }}
    .header-bar {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      border-bottom: 2px solid #0f172a;
      padding-bottom: 1.5rem;
      margin-bottom: 2rem;
    }}
    .header-title h1 {{
      margin: 0;
      font-size: 1.6rem;
      color: #0f172a;
      letter-spacing: -0.02em;
    }}
    .header-title p {{
      margin: 0.25rem 0 0 0;
      font-size: 0.85rem;
      color: #64748b;
      font-weight: 500;
    }}
    .status-stamp {{
      padding: 0.5rem 1rem;
      background: {badge_bg};
      border: 2px solid {badge_border};
      color: {badge_color};
      font-size: 0.8rem;
      font-weight: 800;
      border-radius: 6px;
      letter-spacing: 0.05em;
      text-transform: uppercase;
    }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 1.25rem;
      background: #f1f5f9;
      padding: 1.25rem 1.5rem;
      border-radius: 8px;
      margin-bottom: 2rem;
      font-size: 0.88rem;
    }}
    .meta-item span {{
      color: #64748b;
      display: block;
      font-size: 0.75rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      margin-bottom: 0.2rem;
    }}
    .meta-item strong {{
      color: #0f172a;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, monospace;
      font-size: 0.82rem;
      word-break: break-all;
    }}
    .section-title {{
      font-size: 1rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #0f172a;
      border-bottom: 1px solid #e2e8f0;
      padding-bottom: 0.5rem;
      margin: 2rem 0 1rem 0;
    }}
    table.invariants-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
      margin-bottom: 2rem;
    }}
    table.invariants-table th, table.invariants-table td {{
      padding: 0.75rem 1rem;
      text-align: left;
      border-bottom: 1px solid #e2e8f0;
    }}
    table.invariants-table th {{
      background: #f8fafc;
      color: #475569;
      font-weight: 600;
      font-size: 0.78rem;
      text-transform: uppercase;
    }}
    .status-pass {{ color: #16a34a; font-weight: 700; }}
    .status-fail {{ color: #dc2626; font-weight: 700; }}
    
    .signature-grid {{
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 3rem;
      margin-top: 3.5rem;
      padding-top: 2rem;
      border-top: 1px dashed #cbd5e1;
    }}
    .sig-block {{
      text-align: left;
    }}
    .sig-line {{
      border-bottom: 1px solid #0f172a;
      margin-bottom: 0.5rem;
      height: 35px;
    }}
    .sig-role {{
      font-size: 0.8rem;
      font-weight: 700;
      color: #0f172a;
    }}
    .sig-desc {{
      font-size: 0.72rem;
      color: #64748b;
    }}
    .footer-seal {{
      margin-top: 2.5rem;
      text-align: center;
      font-size: 0.75rem;
      color: #94a3b8;
      border-top: 1px solid #e2e8f0;
      padding-top: 1rem;
      font-family: ui-monospace, SFMono-Regular, monospace;
    }}
    @media print {{
      body {{ background: #ffffff; padding: 0; }}
      .cert-sheet {{ border: none; box-shadow: none; padding: 0; }}
    }}
  </style>
</head>
<body>
  <div class="cert-sheet">
    <div class="header-bar">
      <div class="header-title">
        <h1>PYCHECK STATIC ANALYSIS REPORT</h1>
        <p>Generated by PyCheck &bull; Automated source-code scan</p>
        <p style="color: #0f172a; font-weight: 600; margin-top: 0.4rem;">Project label: {firm_display}</p>
      </div>
      <div class="status-stamp">{status_badge}</div>
    </div>

    <div class="meta-grid">
      <div class="meta-item">
        <span>Report Identification</span>
        <strong>{cert_id}</strong>
      </div>
      <div class="meta-item">
        <span>Scan Timestamp (UTC)</span>
        <strong>{timestamp}</strong>
      </div>
      <div class="meta-item">
        <span>Target Git Commit SHA</span>
        <strong>{commit} (branch: {branch})</strong>
      </div>
      <div class="meta-item">
        <span>Coverage & Scope</span>
        <strong>{scanned_count} files ({unscanned_count} local imports not scanned)</strong>
      </div>
      <div class="meta-item">
        <span>Finding Counts</span>
        <strong>{total_errors} errors · {total_warnings} warnings · {cert.get('total_infos', 0)} info</strong>
      </div>
    </div>

    <div class="section-title">Static Analysis Findings Summary</div>
    <table class="invariants-table">
      <thead>
        <tr>
          <th>Rule Category</th>
          <th>Coverage</th>
          <th>Scan Result</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>Temporal Rules</strong><br><small style="color: #64748b;">Checks supported patterns such as future shifts, backward fills, and centered windows</small></td>
          <td>Rules T001–T022</td>
          <td class="{'status-pass' if category_findings.get('temporal', {}).get('error_count', 0) == 0 else 'status-fail'}">{t_status}</td>
        </tr>
        <tr>
          <td><strong>Data Flow &amp; Partition Provenance</strong><br><small style="color: #64748b;">Checks supported patterns for taint and train/test contamination</small></td>
          <td>Rules F001–F002</td>
          <td class="{'status-pass' if category_findings.get('data_flow', {}).get('error_count', 0) == 0 else 'status-fail'}">{f_status}</td>
        </tr>
        <tr>
          <td><strong>Causal Confusion Rules</strong><br><small style="color: #64748b;">Checks supported patterns associated with causal analysis</small></td>
          <td>Rules C001–C007</td>
          <td class="{'status-pass' if category_findings.get('causal', {}).get('error_count', 0) == 0 else 'status-fail'}">{c_status}</td>
        </tr>
        <tr>
          <td><strong>Uncertainty Rules</strong><br><small style="color: #64748b;">Checks supported prediction, calibration, and evaluation patterns</small></td>
          <td>Rules U001–U006</td>
          <td class="{'status-pass' if category_findings.get('uncertainty', {}).get('error_count', 0) == 0 else 'status-fail'}">{u_status}</td>
        </tr>
        <tr>
          <td><strong>Data Quality Rules</strong><br><small style="color: #64748b;">Checks selected error-handling and data-operation patterns</small></td>
          <td>Rules D002–D003</td>
          <td class="{'status-pass' if category_findings.get('data_quality', {}).get('error_count', 0) == 0 else 'status-fail'}">{d_status}</td>
        </tr>
      </tbody>
    </table>

    <div class="section-title">Scope and Limitations</div>
    <p style="font-size: 0.82rem; color: #475569; line-height: 1.5;">
      This report summarizes supported static-analysis checks for the files scanned. “No error or warning findings” means this scan found no matching error-level or warning-level diagnostics; it does not prove that a strategy is correct, causal, profitable, or free of all leakage. Review informational findings and confirm that the intended files and dependencies were included.
    </p>

    <div class="footer-seal">
      SHA-256 Report Digest: {digest}<br>
      PyCheck v{__version__} &bull; Data-flow checks are summarized separately from the {len(ALL_RULES)} registered rules.<br>
      A digest is not a digital signature or independent attestation.
    </div>
  </div>
</body>
</html>
"""
    return html_template


# Deprecated import compatibility. This function generates a scan report, not an audit certificate.
generate_html_audit_report = generate_html_static_analysis_report
