import sys
import json
import os
import hashlib
from fnmatch import fnmatchcase
from typing import Dict, Any, List

from pycheck import __version__
from pycheck.analyzer import analyze_file, format_output
from pycheck.rules import ALL_RULES
from pycheck.audit import generate_static_analysis_report, format_static_analysis_report
from pycheck.config import load_config
from pycheck.sarif import generate_sarif, format_github_action_annotation
from pycheck.report_generator import generate_html_static_analysis_report


def _is_excluded_path(relative_path: str, patterns: List[str]) -> bool:
    """Match configured globs or directory names without substring false positives."""
    relative_path = relative_path.replace("\\", "/").strip("/")
    path_parts = set(relative_path.split("/"))
    basename = relative_path.rsplit("/", 1)[-1]
    for raw_pattern in patterns:
        pattern = str(raw_pattern).replace("\\", "/").strip("/")
        if not pattern:
            continue
        if pattern in path_parts:
            return True
        candidate_patterns = [pattern, f"**/{pattern}"]
        if pattern.startswith("**/"):
            candidate_patterns.append(pattern[3:])
        if any(fnmatchcase(candidate, pat) for candidate in (relative_path, basename)
               for pat in candidate_patterns):
            return True
    return False


def _print_quiet_notice(filepath: str, diagnostics: List[Dict[str, Any]]) -> None:
    hidden = sorted({d.get('severity', 'warning') for d in diagnostics if d.get('severity') != 'error'})
    if hidden:
        labels = {"info": "informational", "warning": "warning"}
        description = " and ".join(labels.get(level, level) for level in hidden)
        noun = "findings" if len(hidden) > 1 else "finding"
        print(f"{description.capitalize()} {noun} in {filepath} hidden by quiet mode.")


def main():
    args = sys.argv[1:]

    if '--version' in args or '-V' in args:
        print(f"pycheck {__version__}")
        sys.exit(0)

    if '--activate-license' in args:
        print("Team license activation is not available in this release. Contact sales@neuron-lab.org for CI/CD onboarding.")
        sys.exit(2)

    if '--license-info' in args:
        print("PyCheck team licensing is not available in this release.")
        print("The CLI and CI integrations run in your own environment; contact sales@neuron-lab.org for team onboarding.")
        sys.exit(0)

    if not args or '--help' in args or '-h' in args:
        print("PyCheck — Python ML Safety Analyzer")
        print(f"  {len(ALL_RULES)} rules for temporal leaks, causal confusion, and uncertainty bugs\n")
        print("Usage: pycheck <path> [options]\n")
        print("Options:")
        print("  --version, -V          Show version and exit")
        print("  --json                 Output diagnostics as JSON")
        print("  --sarif                Output diagnostics in SARIF v2.1.0 format (GitHub Code Scanning)")
        print("  --sarif-output <file>  Write SARIF independently of other requested reports")
        print("  --gitlab               Output diagnostics in GitLab Code Quality JSON format")
        print("  --github-actions       Emit GitHub Actions workflow annotations")
        print("  --audit, -a            Generate a static-analysis audit report")
        print("                         Exit codes: 0 = no error-level findings, 1 = errors found, 3 = unverifiable")
        print("  --html <file.html>     Generate a printable HTML static-analysis report")
        print("  --firm <name>          Add an optional project label to the HTML report")
        print("  -o, --output <file>    Write JSON / SARIF / GitLab / HTML report directly to file")
        print("  -c, --config <file>    Path to configuration file (.pycheck.toml or pyproject.toml)")
        print("  --ignore <codes>       Comma-separated rule codes to ignore (e.g. C001,U002)")
        print("  --select <codes>       Comma-separated rule codes to exclusively run (e.g. T001,T010)")
        print("  --info                 Include info-level diagnostics")
        print("  --quiet                Only show errors (no warnings)")
        print("  --fail-on-warning      Exit with code 1 when warnings are found")
        print("  --require-files        Exit with code 2 if no Python or notebook files are scanned")
        print("  --list                 List all available rules")
        print("  -h, --help             Show this help message")
        print("\nCI/CD integrations:")
        print("  Web:        https://neuron-lab.org/pycheck")
        print("  Team CI/CD setup: sales@neuron-lab.org\n")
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

    value_options = {'--output', '-o', '--sarif-output', '--config', '-c', '--ignore', '--select', '--html', '--firm'}
    for index, option in enumerate(args):
        if option in value_options and (index + 1 >= len(args) or args[index + 1].startswith('-')):
            print(f"Error: {option} requires a value.", file=sys.stderr)
            sys.exit(2)

    is_json = '--json' in args
    sarif_output_file = None
    if '--sarif-output' in args:
        idx = args.index('--sarif-output')
        if idx + 1 < len(args):
            sarif_output_file = args[idx + 1]
    is_sarif = '--sarif' in args or sarif_output_file is not None
    is_gitlab = '--gitlab' in args
    is_audit = '--audit' in args or '-a' in args or (len(args) > 0 and args[0] == 'audit')
    fail_on_warning = '--fail-on-warning' in args
    require_files = '--require-files' in args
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
    skip_args = {'--output', '-o', '--sarif-output', '--config', '-c', '--ignore', '--select', '--html', '--firm', '--activate-license'}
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

    if os.path.isfile(filepath) and not filepath.lower().endswith(('.py', '.ipynb')):
        print(f"Error: Unsupported file type: {filepath}. Provide a Python (.py) or notebook (.ipynb) file.", file=sys.stderr)
        sys.exit(2)

    abs_path = os.path.abspath(filepath)
    # Prevent accidental recursive scan of entire root filesystem
    if abs_path in ('/', 'C:\\', 'c:\\', 'D:\\', 'd:\\'):
        print(f"Error: Refusing to scan root filesystem '{filepath}'. Please specify a project directory or file.")
        sys.exit(1)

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
        ignored_dirs = {
            '.git', '__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache',
            '.hypothesis', '.venv', 'venv', 'env', '.tox', '.nox', 'node_modules',
            'dist', 'build', '.egg-info'
        }
        for root, dirs, files in os.walk(filepath):
            dirs[:] = [d for d in dirs if d not in ignored_dirs]
            for f in files:
                if f.lower().endswith(('.py', '.ipynb')):
                    files_to_scan.append(os.path.join(root, f))
    else:
        if filepath.lower().endswith(('.py', '.ipynb')):
            files_to_scan = [filepath]

    if cfg.exclude:
        filtered = []
        exclude_base = filepath if os.path.isdir(filepath) else os.path.dirname(os.path.abspath(filepath))
        for f in files_to_scan:
            rel = os.path.relpath(f, exclude_base).replace('\\', '/')
            if not _is_excluded_path(rel, cfg.exclude):
                filtered.append(f)
        files_to_scan = filtered

    sort_base = filepath if os.path.isdir(filepath) else os.path.dirname(os.path.abspath(filepath))
    files_to_scan.sort(key=lambda f: os.path.relpath(f, sort_base).replace("\\", "/").casefold())

    if not files_to_scan:
        if require_files:
            print(f"Error: No Python (.py) or notebook (.ipynb) files found to scan in {filepath}.", file=sys.stderr)
            if is_sarif:
                sarif_doc = generate_sarif({}, ALL_RULES, version=__version__)
                sarif_path = sarif_output_file or output_file
                if sarif_path:
                    with open(sarif_path, 'w', encoding='utf-8') as f:
                        json.dump(sarif_doc, f, indent=2)
            elif is_json:
                json_content = "{}\n"
                if output_file:
                    with open(output_file, 'w', encoding='utf-8') as f:
                        f.write(json_content)
                else:
                    print(json_content, end="")
            elif is_gitlab:
                if output_file:
                    with open(output_file, 'w', encoding='utf-8') as f:
                        f.write("[]\n")
                else:
                    print("[]")
            sys.exit(2)
        if is_json:
            if output_file:
                with open(output_file, 'w', encoding='utf-8') as f:
                    f.write("{}\n")
            else:
                print("{}")
        elif is_sarif:
            sarif_doc = generate_sarif({}, ALL_RULES, version=__version__)
            sarif_path = sarif_output_file or output_file
            if sarif_path:
                with open(sarif_path, 'w', encoding='utf-8') as f:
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
    total_infos = 0
    files_with_issues = 0
    all_json_results = {}
    gitlab_issues = []

    for f_path in files_to_scan:
        source_lines = []
        try:
            diagnostics, source_lines = analyze_file(f_path, ignore=cfg.ignore, select=cfg.select)
        except SyntaxError as e:
            syntax_errors.append((f_path, str(e)))
            diagnostics = [{
                "line": max(1, e.lineno or 1),
                "col": max(0, (e.offset or 1) - 1),
                "severity": "error",
                "code": "PYCHECK_SYNTAX",
                "message": f"Python syntax error: {e.msg}",
                "help": "Fix the syntax error so PyCheck can analyze this file."
            }]
            if hasattr(e, 'notebook_cell'):
                diagnostics[0]['notebook_cell'] = e.notebook_cell
                diagnostics[0]['notebook_cell_line'] = e.notebook_cell_line
        except UnicodeDecodeError as e:
            diagnostics = [{
                "line": 1,
                "col": 0,
                "severity": "error",
                "code": "PYCHECK_ENCODING",
                "message": f"Source encoding mismatch ({e.encoding}): cannot decode bytes at position {e.start}-{e.end}",
                "help": "Ensure the file bytes match its PEP 263 # coding: header (or re-save as UTF-8 without a conflicting header)."
            }]
        except Exception as e:
            diagnostics = [{
                "line": 1,
                "col": 0,
                "severity": "error",
                "code": "PYCHECK_ENGINE",
                "message": f"PyCheck could not analyze this file ({type(e).__name__}): {e}",
                "help": "Check the file format and encoding. If the issue persists, report it to the PyCheck maintainers."
            }]

        # Keep failure accounting independent from --quiet and presentation filters.
        err_count = sum(1 for d in diagnostics if d['severity'] == 'error')
        warn_count = sum(1 for d in diagnostics if d['severity'] == 'warning')
        info_count = sum(1 for d in diagnostics if d['severity'] == 'info')
        total_errors += err_count
        total_warnings += warn_count
        total_infos += info_count
        if not show_info:
            diagnostics = [d for d in diagnostics if d['severity'] != 'info']

        if diagnostics:
            files_with_issues += 1
            # Preserve warnings in reports; --quiet only changes console presentation.
            all_json_results[f_path] = diagnostics

        if is_quiet:
            visible_diagnostics = [d for d in diagnostics if d['severity'] == 'error']
        else:
            visible_diagnostics = diagnostics

        if is_github_actions:
            for d in visible_diagnostics:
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
                notebook_context = ""
                if 'notebook_cell' in d:
                    notebook_context = f" (notebook cell {d['notebook_cell'] + 1}, line {d['notebook_cell_line']})"
                fp = hashlib.sha256(
                    f"{rel_path}:{d.get('line', 1)}:{d.get('code', 'P000')}:{d.get('message', '')}".encode('utf-8')
                ).hexdigest()
                gitlab_issues.append({
                    "description": f"[{d.get('code', 'PYCHECK')}] {d.get('message', '')}{notebook_context}",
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
            if is_quiet and diagnostics:
                _print_quiet_notice(f_path, diagnostics)
            if visible_diagnostics or not (is_quiet and diagnostics):
                format_output(f_path, visible_diagnostics, source_lines, show_info=show_info)

    target_html = html_file or (output_file if output_file and output_file.endswith('.html') else None)

    sarif_path = sarif_output_file
    if sarif_path is None and output_file and not (is_audit or target_html):
        sarif_path = output_file
    if is_sarif:
        sarif_doc = generate_sarif(all_json_results, ALL_RULES, version=__version__)
        sarif_content = json.dumps(sarif_doc, indent=2)
        if sarif_path:
            with open(sarif_path, 'w', encoding='utf-8') as f:
                f.write(sarif_content)
            print(f"SARIF v2.1.0 Report written to: {sarif_path}\n")
        elif not (is_audit or target_html):
            print(sarif_content)

    if is_audit or target_html:
        report = generate_static_analysis_report(
            target_path=filepath,
            total_files=len(files_to_scan),
            total_errors=total_errors,
            total_warnings=total_warnings,
            diagnostics_by_file=all_json_results,
            scanned_file_paths=files_to_scan,
            syntax_errors=syntax_errors
        )
        if firm_name:
            report["project_label"] = firm_name
        if target_html:
            html_content = generate_html_static_analysis_report(report, firm_name=firm_name)
            with open(target_html, 'w', encoding='utf-8') as f:
                f.write(html_content)
            print(f"✓ PyCheck HTML audit report written to: {target_html}\n")

        if output_file and not output_file.endswith('.html') and not is_sarif:
            if output_file.endswith('.json'):
                with open(output_file, 'w', encoding='utf-8') as f:
                    json.dump(report, f, indent=2)
            else:
                with open(output_file, 'w', encoding='utf-8') as f:
                    f.write(format_static_analysis_report(report))
            print(f"PyCheck audit report written to: {output_file}\n")

        if is_audit:
            print(format_static_analysis_report(report))
            if not (is_json or is_sarif or is_gitlab):
                for report_path, report_diagnostics in all_json_results.items():
                    if is_quiet:
                        visible = [d for d in report_diagnostics if d['severity'] == 'error']
                    else:
                        visible = report_diagnostics
                    if is_quiet and report_diagnostics:
                        _print_quiet_notice(report_path, report_diagnostics)
                    if visible or not (is_quiet and report_diagnostics):
                        format_output(report_path, visible, [])
            print()
    elif is_sarif:
        pass  # SARIF is written independently above so other reports can be requested too.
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
            print(f"  Total: {total_errors} error(s), {total_warnings} warning(s), {total_infos} info finding(s)")
            if output_file or sarif_path:
                report_type = "SARIF v2.1.0" if is_sarif else ("GitLab Code Quality" if is_gitlab else "JSON")
                print(f"  {report_type} Report written to: {sarif_path or output_file}")
            if files_with_issues > 0:
                print("-----------------------------------------------------------------")
                if total_errors > 0:
                    print(f"  {total_errors} error-level finding(s) require review before relying on this pipeline")
                elif total_warnings > 0:
                    print(f"  {total_warnings} warning-level finding(s) require review")
                print("  --> PyCheck Documentation & CI/CD: https://github.com/neuronlabs-ai/pycheck")
            print("=================================================================\n")

    if is_audit:
        if report["audit_status"].startswith("UNVERIFIABLE"):
            sys.exit(3)
        elif report["audit_status"] == "ERROR_FINDINGS_DETECTED" or total_errors > 0:
            sys.exit(1)
        elif fail_on_warning and total_warnings > 0:
            sys.exit(1)
        else:
            sys.exit(0)
    elif syntax_errors:
        sys.exit(2)
    elif total_errors > 0:
        sys.exit(1)
    elif fail_on_warning and total_warnings > 0:
        sys.exit(1)


if __name__ == '__main__':
    main()
