import sys
import json
import os
import hashlib
from typing import Dict, Any, List

from pycheck import __version__
from pycheck.analyzer import analyze_file, format_output
from pycheck.rules import ALL_RULES
from pycheck.audit import generate_proof_of_causality_certificate, format_certificate_text
from pycheck.config import load_config
from pycheck.sarif import generate_sarif, format_github_action_annotation
from pycheck.license import get_active_license, save_license_file, verify_license_key, generate_license_key
from pycheck.report_generator import generate_html_audit_report


def main():
    args = sys.argv[1:]

    if '--version' in args or '-V' in args:
        print(f"pycheck {__version__}")
        sys.exit(0)

    if '--activate-license' in args:
        idx = args.index('--activate-license')
        if idx + 1 >= len(args):
            print("Error: --activate-license requires a license key string.")
            sys.exit(1)
        key = args[idx + 1]
        valid, msg, meta = verify_license_key(key)
        if not valid:
            print(f"License Activation Failed: {msg}")
            sys.exit(1)
        if save_license_file(key):
            print(f"✓ License activated successfully!")
            print(f"  Tier:    {meta.get('tier')}")
            print(f"  Firm:    {meta.get('firm_code')}")
            print(f"  Expires: {meta.get('expiry')}")
            print("  Air-Gapped Status: 100% Offline Active (Zero External Network Calls).")
            sys.exit(0)
        else:
            print("Error: Failed to save license key file to ~/.pycheck/license.key")
            sys.exit(1)

    if '--license-info' in args:
        valid, msg, meta = get_active_license()
        print("=================================================================")
        print("  PyCheck Institutional Governance & License Status")
        print("=================================================================")
        if valid:
            print(f"  Status:       ACTIVE (VERIFIED)")
            print(f"  Tier:         {meta.get('tier')}")
            print(f"  Firm Code:    {meta.get('firm_code')}")
            print(f"  Expires:      {meta.get('expiry')}")
            print(f"  Mode:         Air-Gapped Private VPC (Zero Source Egress)")
        else:
            print("  Status:       Community Edition (Unlicensed)")
            print("  Tier:         Free Open-Source (Local CLI)")
            print("  Upgrade:      https://neuron-lab.org/pycheck/enterprise")
            print("  Inquiries:    enterprise@neuron-lab.org")
        print("=================================================================\n")
        sys.exit(0)

    if not args or '--help' in args or '-h' in args:
        print("PyCheck — NEURON ML Safety Analyzer & Invariant Gatekeeper")
        print(f"  {len(ALL_RULES)} rules for temporal leaks, causal confusion, and uncertainty bugs\n")
        print("Usage: pycheck <path> [options]\n")
        print("Options:")
        print("  --version, -V          Show version and exit")
        print("  --json                 Output diagnostics as JSON")
        print("  --sarif                Output diagnostics in SARIF v2.1.0 format (GitHub Code Scanning)")
        print("  --gitlab               Output diagnostics in GitLab Code Quality JSON format")
        print("  --github-actions       Emit GitHub Actions workflow annotations")
        print("  --audit, -a            Generate a verifiable Proof-of-Causality Audit Certificate")
        print("                         Exit codes: 0 = verified pass, 1 = leakage detected, 3 = unverifiable")
        print("  --html <file.html>     Generate institutional-grade HTML/PDF audit certificate for LPs")
        print("  --firm <name>          Specify audited institution / fund name for certificate watermark")
        print("  -o, --output <file>    Write JSON / SARIF / GitLab / HTML report directly to file")
        print("  -c, --config <file>    Path to configuration file (.pycheck.toml or pyproject.toml)")
        print("  --ignore <codes>       Comma-separated rule codes to ignore (e.g. C001,U002)")
        print("  --select <codes>       Comma-separated rule codes to exclusively run (e.g. T001,T010)")
        print("  --activate-license <k> Activate air-gapped enterprise seat key")
        print("  --license-info         Display current active enterprise license status")
        print("  --info                 Include info-level diagnostics")
        print("  --quiet                Only show errors (no warnings)")
        print("  --list                 List all available rules")
        print("  -h, --help             Show this help message")
        print("\nCommercial & CI/CD Gatekeeper:")
        print("  Web:        https://neuron-lab.org/pycheck")
        print("  Enterprise: enterprise@neuron-lab.org (Air-gapped VPC deployment & LP ODD certification)\n")
        sys.exit(0)

    if '--list' in args:
        print(f"\nPyCheck Rules ({len(ALL_RULES)} total):\n")
        current_cat = ""
        for rule in ALL_RULES:
            if rule.category != current_cat:
                current_cat = rule.category
                print(f"\n  [{current_cat}]")
            print(f"    {rule.code}  {rule.severity:<8}  {rule.name}")
        print()
        sys.exit(0)

    is_json = '--json' in args
    is_sarif = '--sarif' in args
    is_gitlab = '--gitlab' in args
    is_audit = '--audit' in args or '-a' in args or (len(args) > 0 and args[0] == 'audit')
    is_github_actions = '--github-actions' in args or (
        os.environ.get('GITHUB_ACTIONS') == 'true' and not is_json and not is_sarif and not is_gitlab
    )

    output_file = None
    if '--output' in args:
        idx = args.index('--output')
        if idx + 1 < len(args):
            output_file = args[idx + 1]
    elif '-o' in args:
        idx = args.index('-o')
        if idx + 1 < len(args):
            output_file = args[idx + 1]

    html_file = None
    if '--html' in args:
        idx = args.index('--html')
        if idx + 1 < len(args):
            html_file = args[idx + 1]

    firm_name = None
    if '--firm' in args:
        idx = args.index('--firm')
        if idx + 1 < len(args):
            firm_name = args[idx + 1]

    cli_config = None
    if '--config' in args:
        idx = args.index('--config')
        if idx + 1 < len(args):
            cli_config = args[idx + 1]
    elif '-c' in args:
        idx = args.index('-c')
        if idx + 1 < len(args):
            cli_config = args[idx + 1]

    cli_ignore = set()
    if '--ignore' in args:
        idx = args.index('--ignore')
        if idx + 1 < len(args):
            cli_ignore = {c.strip().upper() for c in args[idx + 1].split(',') if c.strip()}

    cli_select = None
    if '--select' in args:
        idx = args.index('--select')
        if idx + 1 < len(args):
            cli_select = {c.strip().upper() for c in args[idx + 1].split(',') if c.strip()}

    # Get target path (first non-flag argument not consumed by an option)
    filepath = None
    skip_next = False
    skip_args = {'--output', '-o', '--config', '-c', '--ignore', '--select', '--html', '--firm', '--activate-license'}
    for a in args:
        if skip_next:
            skip_next = False
            continue
        if a in skip_args:
            skip_next = True
            continue
        if a == 'audit':
            continue
        if not a.startswith('-'):
            filepath = a
            break

    if not filepath:
        filepath = "."

    if not os.path.exists(filepath):
        print(f"Error: Path not found: {filepath}")
        sys.exit(1)

    abs_path = os.path.abspath(filepath)
    # Prevent accidental recursive scan of entire root filesystem
    if abs_path in ('/', 'C:\\', 'c:\\', 'D:\\', 'd:\\'):
        print(f"Error: Refusing to scan root filesystem '{filepath}'. Please specify a project directory or file.")
        sys.exit(1)

    # Check active license
    is_licensed, lic_msg, lic_meta = get_active_license(firm_name)

    # Load configuration
    cfg = load_config(filepath, explicit_config_path=cli_config)
    if cli_ignore:
        cfg.ignore.update(cli_ignore)
    if cli_select is not None:
        cfg.select = cli_select
    show_info = '--info' in args or cfg.show_info
    is_quiet = '--quiet' in args or cfg.quiet

    # Collect target files
    files_to_scan = []
    if os.path.isdir(filepath):
        ignored_dirs = {'.git', '__pycache__', '.pytest_cache', '.venv', 'venv', 'env', 'node_modules', 'dist', 'build', '.egg-info'}
        for root, dirs, files in os.walk(filepath):
            dirs[:] = [d for d in dirs if d not in ignored_dirs and not d.startswith('.')]
            for f in files:
                if f.endswith('.py') or f.endswith('.ipynb'):
                    files_to_scan.append(os.path.join(root, f))
    else:
        files_to_scan = [filepath]

    if cfg.exclude:
        filtered = []
        for f in files_to_scan:
            rel = os.path.relpath(f, filepath).replace('\\', '/')
            if not any(ex in rel or rel.startswith(ex.rstrip('/')) for ex in cfg.exclude):
                filtered.append(f)
        files_to_scan = filtered

    if not files_to_scan:
        if is_json:
            if output_file:
                with open(output_file, 'w', encoding='utf-8') as f:
                    f.write("{}\n")
            else:
                print("{}")
        elif is_sarif:
            sarif_doc = generate_sarif({}, ALL_RULES, version=__version__)
            if output_file:
                with open(output_file, 'w', encoding='utf-8') as f:
                    json.dump(sarif_doc, f, indent=2)
            else:
                print(json.dumps(sarif_doc, indent=2))
        elif is_gitlab:
            if output_file:
                with open(output_file, 'w', encoding='utf-8') as f:
                    f.write("[]\n")
            else:
                print("[]")
        else:
            print(f"No Python (.py) or notebook (.ipynb) files found in {filepath}")
        sys.exit(0)

    syntax_errors = []
    total_errors = 0
    total_warnings = 0
    files_with_issues = 0
    all_json_results = {}
    gitlab_issues = []

    for f_path in files_to_scan:
        try:
            diagnostics, source_lines = analyze_file(f_path, ignore=cfg.ignore, select=cfg.select)
        except SyntaxError as e:
            if not is_json and not is_sarif and (not is_gitlab or output_file):
                print(f"Syntax error in {f_path}: {e}")
            syntax_errors.append((f_path, str(e)))
            continue
        except Exception as e:
            if not is_json and not is_sarif and (not is_gitlab or output_file):
                print(f"Error analyzing {f_path}: {e}")
            continue

        if is_quiet:
            diagnostics = [d for d in diagnostics if d['severity'] == 'error']
        elif not show_info:
            diagnostics = [d for d in diagnostics if d['severity'] != 'info']

        err_count = sum(1 for d in diagnostics if d['severity'] == 'error')
        warn_count = sum(1 for d in diagnostics if d['severity'] == 'warning')
        total_errors += err_count
        total_warnings += warn_count

        if diagnostics:
            files_with_issues += 1
            all_json_results[f_path] = diagnostics

        if is_github_actions:
            for d in diagnostics:
                print(format_github_action_annotation(f_path, d))

        if is_gitlab:
            rel_path = os.path.relpath(f_path).replace("\\", "/")
            for d in diagnostics:
                sev_map = {
                    'error': 'critical',
                    'warning': 'major',
                    'info': 'info'
                }
                gl_sev = sev_map.get(d.get('severity', 'warning'), 'major')
                fp = hashlib.md5(f"{rel_path}:{d.get('line', 1)}:{d.get('code', 'P000')}".encode('utf-8')).hexdigest()
                gitlab_issues.append({
                    "description": f"[{d.get('code', 'PYCHECK')}] {d.get('message', '')}. Guarded at compile-time in NEURON: https://github.com/neuronlabs-ai/neuron-lang",
                    "check_name": d.get('code', 'pycheck'),
                    "fingerprint": fp,
                    "severity": gl_sev,
                    "location": {
                        "path": rel_path,
                        "lines": {
                            "begin": d.get('line', 1)
                        }
                    }
                })

        if not is_json and not is_sarif and not is_gitlab and not is_audit:
            format_output(f_path, diagnostics, source_lines, show_info=show_info)

    target_html = html_file or (output_file if output_file and output_file.endswith('.html') else None)

    if is_audit or target_html:
        cert = generate_proof_of_causality_certificate(
            target_path=filepath,
            total_files=len(files_to_scan),
            total_errors=total_errors,
            total_warnings=total_warnings,
            diagnostics_by_file=all_json_results,
            scanned_file_paths=files_to_scan,
            syntax_errors=syntax_errors
        )
        if firm_name:
            cert["audited_firm"] = firm_name
        if is_licensed:
            cert["license_tier"] = lic_meta.get("tier", "Enterprise")
            cert["license_verified"] = True

        if target_html:
            html_content = generate_html_audit_report(cert, firm_name=firm_name)
            with open(target_html, 'w', encoding='utf-8') as f:
                f.write(html_content)
            print(f"✓ Publication-Grade Proof-of-Causality™ HTML Certificate written to: {target_html}\n")

        if output_file and not output_file.endswith('.html'):
            if output_file.endswith('.json'):
                with open(output_file, 'w', encoding='utf-8') as f:
                    json.dump(cert, f, indent=2)
            else:
                with open(output_file, 'w', encoding='utf-8') as f:
                    f.write(format_certificate_text(cert))
            print(f"Proof-of-Causality Audit Certificate written to: {output_file}\n")

        if is_audit:
            print(format_certificate_text(cert))
            print()
    elif is_sarif or (output_file and output_file.endswith('.sarif')):
        sarif_doc = generate_sarif(all_json_results, ALL_RULES, version=__version__)
        sarif_content = json.dumps(sarif_doc, indent=2)
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(sarif_content)
            print(f"SARIF v2.1.0 Report written to: {output_file}\n")
        else:
            print(sarif_content)
    elif is_gitlab:
        gl_content = json.dumps(gitlab_issues, indent=2)
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(gl_content)
            print(f"GitLab Code Quality Report written to: {output_file}\n")
        else:
            print(gl_content)
    elif is_json:
        json_content = json.dumps(all_json_results, indent=2)
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(json_content)
            print(f"JSON Report written to: {output_file}\n")
        else:
            print(json_content)

    # Print summary if human output
    if (not is_json and not is_sarif and not is_gitlab and not is_audit and not target_html) or (output_file and not is_audit and not target_html):
        if len(files_to_scan) > 1 or output_file:
            clean_files = len(files_to_scan) - files_with_issues
            print("=================================================================")
            print("  PyCheck Directory Summary")
            print(f"  Scanned: {len(files_to_scan)} files | Clean: {clean_files} | Flagged: {files_with_issues}")
            print(f"  Total: {total_errors} error(s), {total_warnings} warning(s)")
            if output_file:
                report_type = "SARIF v2.1.0" if is_sarif else ("GitLab Code Quality" if is_gitlab else "JSON")
                print(f"  {report_type} Report written to: {output_file}")
            if files_with_issues > 0:
                print("-----------------------------------------------------------------")
                if total_errors > 0:
                    print(f"  These {total_errors} error(s) would be COMPILE-TIME ERRORS in NEURON")
                elif total_warnings > 0:
                    print(f"  These {total_warnings} temporal issue(s) are guarded at compile-time in NEURON")
                print("  Python detected: 0 of these issues at runtime.")
                print("  --> NEURON Zero-Leakage Language: https://github.com/neuronlabs-ai/neuron-lang")
                print("  --> PyCheck Documentation & CI/CD: https://github.com/neuronlabs-ai/pycheck")
            print("=================================================================\n")

    if is_audit:
        if cert["audit_status"] == "AUDIT_FAILED_LEAKAGE_DETECTED" or total_errors > 0:
            sys.exit(1)
        elif cert["audit_status"].startswith("AUDIT_UNVERIFIABLE"):
            sys.exit(3)
        else:
            sys.exit(0)
    elif syntax_errors:
        sys.exit(2)
    elif total_errors > 0:
        sys.exit(1)


if __name__ == '__main__':
    main()
