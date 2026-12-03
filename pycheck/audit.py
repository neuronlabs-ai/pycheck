"""Generate static-analysis reports and SHA-256 digests for PyCheck scans."""

import ast
import hashlib
import json
import os
import subprocess
import time
import tokenize
from urllib.parse import urlsplit, urlunsplit
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional, Set, Tuple

from pycheck.rules import ALL_RULES


def _read_source_for_analysis(filepath: str) -> str:
    """Read Python source with its declared encoding or extract notebook cells."""
    if filepath.lower().endswith('.ipynb'):
        with open(filepath, 'r', encoding='utf-8-sig') as source_file:
            notebook = json.load(source_file)
        cells = []
        for cell in notebook.get('cells', []):
            if cell.get('cell_type') != 'code':
                continue
            source = cell.get('source', [])
            source_text = source if isinstance(source, str) else ''.join(source)
            normalized_lines = []
            for line in source_text.splitlines(keepends=True):
                if line.strip().startswith(('%', '!')):
                    normalized_lines.append(f"# {line}")
                else:
                    normalized_lines.append(line)
            cells.append(''.join(normalized_lines))
        return '\n'.join(cells)
    with tokenize.open(filepath) as source_file:
        return source_file.read()


def _sanitize_remote_url(remote: str) -> str:
    """Strip userinfo and query parameters before storing Git metadata in reports."""
    try:
        parsed = urlsplit(remote)
        if parsed.scheme and parsed.netloc:
            host = parsed.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            if parsed.port:
                host = f"{host}:{parsed.port}"
            return urlunsplit((parsed.scheme, host, parsed.path, "", ""))
    except ValueError:
        return "[redacted invalid remote URL]"
    if "@" in remote:
        return remote.rsplit("@", 1)[-1]
    return remote


def get_git_metadata(repo_path: str) -> Dict[str, str]:
    """Extract git commit hash, branch, and remote URL if available."""
    metadata = {
        "commit": "UNCOMMITTED_LOCAL",
        "branch": "unknown",
        "remote": "local"
    }
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_path if os.path.isdir(repo_path) else os.path.dirname(repo_path) or ".",
            stderr=subprocess.DEVNULL
        ).decode().strip()
        metadata["commit"] = commit
    except Exception:
        pass

    try:
        branch = subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=repo_path if os.path.isdir(repo_path) else os.path.dirname(repo_path) or ".",
            stderr=subprocess.DEVNULL
        ).decode().strip()
        metadata["branch"] = branch
    except Exception:
        pass

    try:
        remote = subprocess.check_output(
            ["git", "config", "--get", "remote.origin.url"],
            cwd=repo_path if os.path.isdir(repo_path) else os.path.dirname(repo_path) or ".",
            stderr=subprocess.DEVNULL
        ).decode().strip()
        metadata["remote"] = _sanitize_remote_url(remote)
    except Exception:
        pass

    return metadata


def find_opaque_constructs(tree: ast.AST) -> List[str]:
    """Detect dynamic or opaque code execution constructs that evade static analysis."""
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child.parent = parent

    reasons = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Name):
                if n.func.id in ('eval', 'exec', '__import__'):
                    reasons.append(f"{n.func.id}() dynamic call")
                elif n.func.id == 'globals':
                    parent = getattr(n, 'parent', None)
                    is_log = False
                    if parent is not None and isinstance(parent, ast.Call):
                        p_func = getattr(parent.func, 'id', getattr(parent.func, 'attr', ''))
                        if p_func in ('print', 'display', 'debug', 'info', 'warning', 'error', 'repr', 'str'):
                            is_log = True
                    if not is_log:
                        reasons.append("globals() dynamic call")
                elif n.func.id in ('locals', 'vars'):
                    # Narrow rule: only flag when result is used dynamically (subscript, call, getattr)
                    # Harmless logging/repr (logger.info(locals()), print(vars())) stays clean
                    parent = getattr(n, 'parent', None)
                    is_opaque_usage = False
                    if parent is not None:
                        if isinstance(parent, ast.Subscript) and parent.value == n:
                            is_opaque_usage = True
                        elif isinstance(parent, ast.Call) and parent.func == n:
                            is_opaque_usage = True
                        elif isinstance(parent, ast.Call) and getattr(parent.func, 'id', '') == 'getattr':
                            is_opaque_usage = True
                    if is_opaque_usage:
                        reasons.append(f"{n.func.id}() dynamic lookup")
                elif n.func.id == 'getattr':
                    # getattr(obj, name) where name is not a literal string constant
                    if len(n.args) >= 2 and not isinstance(n.args[1], ast.Constant):
                        reasons.append("dynamic getattr() with non-literal attribute")
            elif isinstance(n.func, ast.Attribute):
                # .eval() e.g. pd.eval, df.eval
                if n.func.attr == 'eval':
                    reasons.append(".eval() expression evaluation")
                elif n.func.attr == 'methodcaller':
                    reasons.append("operator.methodcaller() dynamic invocation")
                elif isinstance(n.func.value, ast.Name) and n.func.value.id == 'importlib':
                    reasons.append("importlib dynamic module invocation")
        elif isinstance(n, ast.Import):
            for alias in n.names:
                if alias.name == 'importlib' or alias.name.startswith('importlib.'):
                    reasons.append("importlib dynamic import module")
        elif isinstance(n, ast.ImportFrom):
            if n.module and (n.module == 'importlib' or n.module.startswith('importlib.')):
                reasons.append("importlib dynamic import module")
    return sorted(list(set(reasons)))


def find_unscanned_local_imports(scanned_files: List[str], base_target: str) -> List[str]:
    """Identify local imported files/modules that were not included in the scanned files list."""
    scanned_abs = {os.path.normcase(os.path.abspath(f)) for f in scanned_files}
    base_dir = base_target if os.path.isdir(base_target) else os.path.dirname(os.path.abspath(base_target)) or "."
    base_dir_abs = os.path.abspath(base_dir)
    unscanned = set()

    candidate_roots = [base_dir_abs]
    src_dir = os.path.join(base_dir_abs, "src")
    if os.path.isdir(src_dir):
        candidate_roots.append(src_dir)

    for f in scanned_files:
        if not os.path.isfile(f) or not f.lower().endswith(('.py', '.ipynb')):
            continue
        try:
            tree = ast.parse(_read_source_for_analysis(f), filename=f)
        except Exception:
            continue

        f_dir = os.path.dirname(os.path.abspath(f))
        search_dirs = list(dict.fromkeys([f_dir] + candidate_roots))

        for n in ast.walk(tree):
            import_targets = []
            if isinstance(n, ast.Import):
                for alias in n.names:
                    parts = alias.name.split('.')
                    import_targets.append(parts)
            elif isinstance(n, ast.ImportFrom):
                if n.level and n.level > 0:
                    cur = f_dir
                    for _ in range(n.level - 1):
                        cur = os.path.dirname(cur)
                    if n.module:
                        parts = n.module.split('.')
                        import_targets.append(parts)
                        for alias in n.names:
                            import_targets.append(parts + [alias.name])
                    else:
                        for alias in n.names:
                            import_targets.append([alias.name])
                    search_dirs_for_node = [cur]
                elif n.module:
                    parts = n.module.split('.')
                    import_targets.append(parts)
                    for alias in n.names:
                        import_targets.append(parts + [alias.name])
                    search_dirs_for_node = search_dirs
                else:
                    search_dirs_for_node = search_dirs

                for s_dir in search_dirs_for_node:
                    for parts in import_targets:
                        rel_path = os.path.join(s_dir, *parts)
                        py_file = rel_path + ".py"
                        init_file = os.path.join(rel_path, "__init__.py")
                        if os.path.isfile(py_file):
                            target_abs = os.path.abspath(py_file)
                            if os.path.normcase(target_abs) not in scanned_abs:
                                unscanned.add(os.path.relpath(target_abs, base_dir_abs).replace('\\', '/'))
                        elif os.path.isfile(init_file):
                            target_abs = os.path.abspath(init_file)
                            if os.path.normcase(target_abs) not in scanned_abs:
                                unscanned.add(os.path.relpath(os.path.dirname(target_abs), base_dir_abs).replace('\\', '/'))
                continue

            for s_dir in search_dirs:
                for parts in import_targets:
                    rel_path = os.path.join(s_dir, *parts)
                    py_file = rel_path + ".py"
                    init_file = os.path.join(rel_path, "__init__.py")
                    if os.path.isfile(py_file):
                        target_abs = os.path.abspath(py_file)
                        if os.path.normcase(target_abs) not in scanned_abs:
                            unscanned.add(os.path.relpath(target_abs, base_dir_abs).replace('\\', '/'))
                    elif os.path.isfile(init_file):
                        target_abs = os.path.abspath(init_file)
                        if os.path.normcase(target_abs) not in scanned_abs:
                            unscanned.add(os.path.relpath(os.path.dirname(target_abs), base_dir_abs).replace('\\', '/'))

    return sorted(list(unscanned))


def generate_static_analysis_report(
    target_path: str,
    total_files: int,
    total_errors: int,
    total_warnings: int,
    diagnostics_by_file: Dict[str, List[Dict[str, Any]]],
    scanned_file_paths: Optional[List[str]] = None,
    syntax_errors: Optional[List[Tuple[str, str]]] = None
) -> Dict[str, Any]:
    """Generate a report payload summarizing the static-analysis scan."""
    git_meta = get_git_metadata(target_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    is_clean = (total_errors == 0)
    total_infos = sum(
        1 for diagnostics in diagnostics_by_file.values()
        for diagnostic in diagnostics
        if diagnostic.get("severity") == "info"
    )

    # Categories breakdown
    temporal_errors = 0
    causal_errors = 0
    provenance_errors = 0
    uncertainty_errors = 0
    data_quality_errors = 0

    for f_path, diag_list in diagnostics_by_file.items():
        for d in diag_list:
            if d.get("severity") == "error":
                code = d.get("code", "")
                if code.startswith("T"):
                    temporal_errors += 1
                elif code.startswith("C"):
                    causal_errors += 1
                elif code.startswith("F"):
                    provenance_errors += 1
                elif code.startswith("U"):
                    uncertainty_errors += 1
                elif code.startswith("D"):
                    data_quality_errors += 1

    files_to_check = scanned_file_paths[:] if scanned_file_paths else []
    if not files_to_check:
        if os.path.isfile(target_path):
            files_to_check.append(target_path)
        elif os.path.isdir(target_path):
            abs_t = os.path.normcase(os.path.abspath(target_path))
            if abs_t in ('/', 'c:\\', 'd:\\', 'c:/', 'd:/') or (len(abs_t) <= 3 and abs_t[1:3] == ':\\'):
                files_to_check = []
            else:
                ignored_dirs = {'.git', '__pycache__', '.pytest_cache', 'tests', 'test', 'pycheck', 'node_modules', '.venv', 'venv'}
                for root, dirs, files in os.walk(target_path):
                    dirs[:] = [d for d in dirs if d not in ignored_dirs and not d.startswith('.')]
                    for f in files:
                        if f.endswith('.py') or f.endswith('.ipynb'):
                            files_to_check.append(os.path.join(root, f))

    opaque_reasons = []
    for f in files_to_check:
        try:
            tree = ast.parse(_read_source_for_analysis(f), filename=f)
            opaque_reasons.extend(find_opaque_constructs(tree))
        except Exception:
            pass
    opaque_reasons = sorted(list(set(opaque_reasons)))
    has_opaque_code = len(opaque_reasons) > 0

    unscanned_imports = find_unscanned_local_imports(files_to_check, target_path)

    if syntax_errors:
        audit_status = "UNVERIFIABLE_SYNTAX_ERROR"
    elif not is_clean:
        audit_status = "ERROR_FINDINGS_DETECTED"
    elif has_opaque_code:
        audit_status = "UNVERIFIABLE_DYNAMIC_CODE"
    elif unscanned_imports:
        audit_status = "UNVERIFIABLE_UNSCANNED_IMPORTS"
    elif total_warnings > 0:
        audit_status = "WARNING_FINDINGS_DETECTED"
    elif total_infos > 0:
        audit_status = "INFO_FINDINGS_DETECTED"
    else:
        audit_status = "NO_ERROR_OR_WARNING_FINDINGS"

    cert_payload = {
        "standard": "PyCheck Static Analysis Report v1.0",
        "issuer": "PyCheck static analyzer",
        "target_path": os.path.abspath(target_path),
        "git_commit": git_meta["commit"],
        "git_branch": git_meta["branch"],
        "git_remote": git_meta["remote"],
        "timestamp_utc": now_iso,
        "scanned_files_count": total_files,
        "total_errors": total_errors,
        "total_warnings": total_warnings,
        "total_infos": total_infos,
        "audit_status": audit_status,
        "opaque_constructs": opaque_reasons,
        "unscanned_local_imports": unscanned_imports,
        "unscanned_local_imports_count": len(unscanned_imports),
        "category_findings": {
            "temporal": {"error_count": temporal_errors},
            "data_flow": {"error_count": provenance_errors},
            "causal": {"error_count": causal_errors},
            "uncertainty": {"error_count": uncertainty_errors},
            "data_quality": {"error_count": data_quality_errors},
        },
        "breakdown": {
            "temporal_errors": temporal_errors,
            "partition_leak_errors": provenance_errors,
            "causal_confusion_errors": causal_errors,
            "uncertainty_errors": uncertainty_errors,
            "data_quality_errors": data_quality_errors
        },
    }

    # Hash the report payload. This digest is not a signature or attestation.
    raw_serialized = json.dumps(cert_payload, sort_keys=True).encode("utf-8")
    digest_hex = hashlib.sha256(raw_serialized).hexdigest()
    report_id = f"PYCHECK-REPORT-{digest_hex[:16].upper()}"
    cert_payload["report_id"] = report_id
    cert_payload["sha256_report_digest"] = digest_hex

    return cert_payload


def format_static_analysis_report(cert: Dict[str, Any]) -> str:
    """Format the scan report as an ASCII summary."""
    if cert["audit_status"] == "NO_ERROR_OR_WARNING_FINDINGS":
        status_symbol = "[NO ERROR OR WARNING FINDINGS]"
    elif cert["audit_status"] == "WARNING_FINDINGS_DETECTED":
        status_symbol = f"[WARNINGS DETECTED: {cert.get('total_warnings', 0)}]"
    elif cert["audit_status"] == "INFO_FINDINGS_DETECTED":
        status_symbol = f"[INFORMATIONAL FINDINGS: {cert.get('total_infos', 0)}]"
    elif cert["audit_status"] == "UNVERIFIABLE_DYNAMIC_CODE":
        reasons_str = ", ".join(cert.get("opaque_constructs", [])) or "dynamic execution"
        status_symbol = f"[UNVERIFIABLE - DYNAMIC CODE: {reasons_str}]"
    elif cert["audit_status"] == "UNVERIFIABLE_UNSCANNED_IMPORTS":
        imports_str = ", ".join(cert.get("unscanned_local_imports", []))
        status_symbol = f"[UNVERIFIABLE - UNSCANNED LOCAL IMPORTS: {imports_str}]"
    elif cert["audit_status"] == "UNVERIFIABLE_SYNTAX_ERROR":
        status_symbol = "[UNVERIFIABLE - SYNTAX ERROR: invalid Python syntax]"
    else:
        status_symbol = "[ERROR FINDINGS DETECTED]"

    scanned_count = cert['scanned_files_count']
    unscanned_count = cert.get('unscanned_local_imports_count', 0)

    if cert["audit_status"] == "NO_ERROR_OR_WARNING_FINDINGS":
        summary_line = f"no error or warning findings ({len(ALL_RULES)} rules, {scanned_count} file{'s' if scanned_count != 1 else ''} scanned, {unscanned_count} local import{'s' if unscanned_count != 1 else ''} not scanned)"
        cat_status = "no error-level findings"
    elif cert["audit_status"] == "WARNING_FINDINGS_DETECTED":
        summary_line = f"no error-level findings, {cert.get('total_warnings', 0)} warning-level finding(s) detected"
        cat_status = "no matching error-level findings"
    elif cert["audit_status"] == "INFO_FINDINGS_DETECTED":
        summary_line = f"no error or warning findings, {cert.get('total_infos', 0)} informational finding(s) detected"
        cat_status = "no matching error-level findings"
    elif cert["audit_status"].startswith("UNVERIFIABLE"):
        summary_line = f"unverifiable ({scanned_count} file{'s' if scanned_count != 1 else ''} scanned, {unscanned_count} local import{'s' if unscanned_count != 1 else ''} not scanned)"
        cat_status = "UNVERIFIABLE"
    else:
        summary_line = f"error-level findings detected ({cert['total_errors']} error{'s' if cert['total_errors'] != 1 else ''})"
        cat_status = "FAILED"

    lines = [
        "+======================================================================+",
        "|                 PYCHECK STATIC ANALYSIS REPORT                       |",
        "|                Python ML & Data Pipeline Checks                      |",
        "+======================================================================+",
        f"  Report ID:            {cert.get('report_id', 'REPORT-UNASSIGNED')}",
        f"  Scan Status:          {status_symbol}",
        f"  Timestamp (UTC):      {cert['timestamp_utc']}",
        f"  Git Commit SHA:       {cert['git_commit']}",
        f"  Git Branch:           {cert['git_branch']}",
        f"  Scanned Files:        {scanned_count} ({unscanned_count} local imports not scanned)",
        "+----------------------------------------------------------------------+",
        f"  RULE COVERAGE SUMMARY ({len(ALL_RULES)} RULES):",
        f"  Summary: {summary_line}",
        f"  Findings: {cert.get('total_errors', 0)} errors, {cert.get('total_warnings', 0)} warnings, {cert.get('total_infos', 0)} info",
        f"    * Temporal rules (T001-T022):               {category_status(cert, 'temporal', cat_status)}",
        f"    * Data-flow checks (F001-F002; additional): {category_status(cert, 'data_flow', cat_status)}",
        f"    * Causal rules (C001-C007):                 {category_status(cert, 'causal', cat_status)}",
        f"    * Uncertainty rules (U001-U006):            {category_status(cert, 'uncertainty', cat_status)}",
        f"    * Data quality rules (D002-D003):           {category_status(cert, 'data_quality', cat_status)}",
        "+----------------------------------------------------------------------+",
        f"  SHA-256 Report Digest: {cert['sha256_report_digest']}",
        "  Generated by:         PyCheck static analyzer",
        "  Scope:                Supported Python/Jupyter patterns in scanned files",
        "  Limitation:           No known findings is not proof of correctness or no leakage.",
        "+======================================================================+"
    ]
    if cert.get("unscanned_local_imports"):
        lines.append(f"  [!] Unscanned local imports: {', '.join(cert['unscanned_local_imports'])}")
        lines.append("      Audit the full project directory to verify all dependencies: pycheck <dir> --audit")
    if cert.get("opaque_constructs"):
        lines.append(f"  [!] Dynamic constructs detected: {', '.join(cert['opaque_constructs'])}")
        lines.append("      Static analysis cannot reliably inspect dynamically generated code.")
    return "\n".join(lines)


def category_status(report: Dict[str, Any], category: str, fallback: str) -> str:
    """Describe findings in a category without implying formal verification."""
    count = report.get("category_findings", {}).get(category, {}).get("error_count")
    if count is None:
        return fallback
    return "ERROR FINDINGS DETECTED" if count else "no matching error-level findings"


# Deprecated import compatibility. These names no longer generate certificates.
generate_proof_of_causality_certificate = generate_static_analysis_report
format_certificate_text = format_static_analysis_report
