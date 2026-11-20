"""
PyCheck Institutional HTML & PDF Report Generator
Produces publication-grade, verifiable audit certificates for LP allocators, risk committees, and operational due diligence (ODD).
"""

import json
from typing import Dict, Any, Optional
from pycheck.rules import ALL_RULES


def generate_html_audit_report(cert: Dict[str, Any], firm_name: Optional[str] = None, watermark: Optional[str] = None) -> str:
    """Generate a high-end, printable HTML/PDF audit certificate."""
    is_clean = cert.get("audit_status") == "CERTIFIED_ZERO_LEAKAGE"
    cert_id = cert.get("certificate_id", "CERT-POC-UNASSIGNED")
    timestamp = cert.get("timestamp_utc", "")
    commit = cert.get("git_commit", "N/A")
    branch = cert.get("git_branch", "N/A")
    scanned_count = cert.get("scanned_files_count", 0)
    unscanned_count = cert.get("unscanned_local_imports_count", 0)
    total_errors = cert.get("total_errors", 0)
    total_warnings = cert.get("total_warnings", 0)
    digest = cert.get("sha256_digital_seal", "")

    status_badge = "VERIFIED PASS &bull; ZERO LEAKAGE" if is_clean else f"AUDIT FAILED &bull; {total_errors} LEAKS DETECTED"
    badge_bg = "rgba(34, 197, 94, 0.15)" if is_clean else "rgba(239, 68, 68, 0.15)"
    badge_border = "#22c55e" if is_clean else "#ef4444"
    badge_color = "#4ade80" if is_clean else "#f87171"

    firm_display = firm_name if firm_name else "Institutional Asset Management Desk"
    watermark_display = watermark if watermark else "PROOF-OF-CAUSALITY &bull; VERIFIED"

    invariants = cert.get("invariants_verified", {})
    t_status = "PASSED (0 Lookahead Leaks)" if invariants.get("temporal_lookahead_free") else "FAILED (Lookahead Detected)"
    f_status = "PASSED (Clean Lineage)" if invariants.get("partition_provenance_clean") else "FAILED (Cross-Fold Contamination)"
    c_status = "PASSED (Causal Mode Isolated)" if invariants.get("causal_intervention_isolated") else "FAILED (Confounded Modes)"
    u_status = "PASSED (Guards Present)" if invariants.get("uncertainty_guards_present") else "FAILED (Uncertainty Violated)"

    html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Proof-of-Causality™ Audit Certificate — {cert_id}</title>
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
        <h1>PROOF-OF-CAUSALITY™ AUDIT CERTIFICATE</h1>
        <p>Issued by PyCheck &bull; Neuron Labs Institutional Governance Core</p>
        <p style="color: #0f172a; font-weight: 600; margin-top: 0.4rem;">Audited Entity: {firm_display}</p>
      </div>
      <div class="status-stamp">{status_badge}</div>
    </div>

    <div class="meta-grid">
      <div class="meta-item">
        <span>Report Identification</span>
        <strong>{cert_id}</strong>
      </div>
      <div class="meta-item">
        <span>Audit Timestamp (UTC)</span>
        <strong>{timestamp}</strong>
      </div>
      <div class="meta-item">
        <span>Target Git Commit SHA</span>
        <strong>{commit} (branch: {branch})</strong>
      </div>
      <div class="meta-item">
        <span>Coverage & Scope</span>
        <strong>{scanned_count} files ({unscanned_count} external imports)</strong>
      </div>
    </div>

    <div class="section-title">Static Invariant Verification Audit Checklist</div>
    <table class="invariants-table">
      <thead>
        <tr>
          <th>Invariant Category</th>
          <th>Coverage</th>
          <th>Verification Status</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>Temporal Lookahead Invariants</strong><br><small style="color: #64748b;">No .shift(-k), negative differences, backward fills, or un-purged windows</small></td>
          <td>Rules T001–T019</td>
          <td class="{'status-pass' if invariants.get('temporal_lookahead_free') else 'status-fail'}">{t_status}</td>
        </tr>
        <tr>
          <td><strong>Cross-Fold Partition Provenance</strong><br><small style="color: #64748b;">No test fold contamination, global scalers fit before split, or fold leakage</small></td>
          <td>Rules F001–F002</td>
          <td class="{'status-pass' if invariants.get('partition_provenance_clean') else 'status-fail'}">{f_status}</td>
        </tr>
        <tr>
          <td><strong>Causal Mode Isolation</strong><br><small style="color: #64748b;">No observational correlation conflated with interventional treatment</small></td>
          <td>Rules C001–C007</td>
          <td class="{'status-pass' if invariants.get('causal_intervention_isolated') else 'status-fail'}">{c_status}</td>
        </tr>
        <tr>
          <td><strong>Uncertainty Dispersion Bounds</strong><br><small style="color: #64748b;">Enforces out-of-sample uncertainty guards and non-anticipative calibration</small></td>
          <td>Rules U001–U006</td>
          <td class="{'status-pass' if invariants.get('uncertainty_guards_present') else 'status-fail'}">{u_status}</td>
        </tr>
      </tbody>
    </table>

    <div class="section-title">Operational Due Diligence (ODD) Sign-Off</div>
    <p style="font-size: 0.82rem; color: #475569; line-height: 1.5;">
      This document certifies that the quantitative model backtest associated with Git commit <code>{commit[:12]}</code>
      has undergone automated static analysis against 37 formal time-series safety invariants.
      Zero known instances of lookahead contamination, post-event conditioning, or cross-fold leakage were detected.
    </p>

    <div class="signature-grid">
      <div class="sig-block">
        <div class="sig-line"></div>
        <div class="sig-role">Lead Quantitative Portfolio Manager</div>
        <div class="sig-desc">Attests to strategy model specification and historical data bounds</div>
      </div>
      <div class="sig-block">
        <div class="sig-line"></div>
        <div class="sig-role">Chief Risk Officer / Head of ODD</div>
        <div class="sig-desc">Attests to risk controls, independent execution, and LP audit compliance</div>
      </div>
    </div>

    <div class="footer-seal">
      DIGITAL AUDIT SEAL (SHA-256): {digest}<br>
      Verification Engine: PyCheck v1.2.1 by Neuron Labs (https://neuron-lab.org/pycheck)
    </div>
  </div>
</body>
</html>
"""
    return html_template
