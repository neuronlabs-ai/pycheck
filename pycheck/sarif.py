"""
SARIF v2.1.0 generator for PyCheck.
Converts PyCheck diagnostics into standard OASIS SARIF v2.1.0 JSON format
for GitHub Code Scanning, VS Code SARIF Viewer, and CI/CD integrations.
"""

import hashlib
import os
from pathlib import Path
from typing import Dict, List, Any, Optional
from urllib.parse import quote
from pycheck import __version__
from pycheck.rules import ALL_RULES, Rule


_FLOW_RULES = {
    "F001": ("Future-tainted data reaches a model sink", "Future-derived data flows into a model training or prediction sink."),
    "F002": ("Test data reaches a training sink", "Test or contaminated partition data flows into a training sink."),
    "PYCHECK_SYNTAX": ("Python syntax error", "PyCheck could not parse this file as Python source."),
    "PYCHECK_ENCODING": ("Source encoding mismatch", "File bytes do not match the declared PEP 263 source encoding."),
    "PYCHECK_ENGINE": ("PyCheck analysis error", "PyCheck could not complete analysis of this file."),
}


def _rule_to_sarif(rule: Rule) -> Dict[str, Any]:
    sev_map = {
        "error": "error",
        "warning": "warning",
        "info": "note",
    }
    desc = (rule.__doc__ or "").strip()
    if not desc:
        desc = rule.name.replace("_", " ").capitalize()
    first_line = desc.split("\n")[0]

    return {
        "id": rule.code,
        "name": rule.name,
        "shortDescription": {"text": first_line},
        "fullDescription": {"text": desc},
        "defaultConfiguration": {
            "level": sev_map.get(rule.severity, "warning")
        },
        "helpUri": "https://github.com/neuronlabs-ai/pycheck#what-it-catches",
    }


def _diagnostic_rule_to_sarif(code: str, diagnostics: List[Dict[str, Any]]) -> Dict[str, Any]:
    if code in _FLOW_RULES:
        name, description = _FLOW_RULES[code]
        level = "error"
    else:
        name = code
        description = next((d.get("message", "PyCheck diagnostic") for d in diagnostics if d.get("code") == code), "PyCheck diagnostic")
        level = next((d.get("severity", "warning") for d in diagnostics if d.get("code") == code), "warning")
    return {
        "id": code,
        "name": name,
        "shortDescription": {"text": name},
        "fullDescription": {"text": description},
        "defaultConfiguration": {"level": {"error": "error", "warning": "warning", "info": "note"}.get(level, "warning")},
        "helpUri": "https://github.com/neuronlabs-ai/pycheck#what-it-catches",
    }


def generate_sarif(
    diagnostics_by_file: Dict[str, List[Dict[str, Any]]],
    rules: Optional[List[Rule]] = None,
    version: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Generate a SARIF v2.1.0 log document from PyCheck diagnostics.
    """
    if rules is None:
        rules = ALL_RULES

    version = version or __version__
    diagnostics = [d for entries in diagnostics_by_file.values() for d in entries]
    rules_by_code = {r.code: r for r in rules}
    unknown_codes = sorted({d.get("code", "PYCHECK") for d in diagnostics} - set(rules_by_code))
    sarif_rules = [_rule_to_sarif(r) for r in rules]
    sarif_rules.extend(_diagnostic_rule_to_sarif(code, diagnostics) for code in unknown_codes)
    rule_indexes = {r["id"]: i for i, r in enumerate(sarif_rules)}

    sarif_results = []
    fingerprint_occurrences = {}
    sev_map = {
        "error": "error",
        "warning": "warning",
        "info": "note",
    }

    for file_path, diags in sorted(diagnostics_by_file.items()):
        rel_path = os.path.relpath(file_path).replace("\\", "/")
        artifact_uri = quote(rel_path, safe="/-._~")
        for d in diags:
            code = d.get("code", "PYCHECK")
            severity = d.get("severity", "warning")
            message = d.get("message", "")
            suggestion = d.get("suggestion") or d.get("help", "")
            line = d.get("line", 1)
            col = max(1, d.get("col", 0) + 1)

            full_msg = message
            if suggestion:
                full_msg += f". Suggestion: {suggestion}"

            identity = f"{code}\0{rel_path}\0{message}"
            occurrence = fingerprint_occurrences.get(identity, 0)
            fingerprint_occurrences[identity] = occurrence + 1
            fingerprint = hashlib.sha256(f"{identity}\0{occurrence}".encode("utf-8")).hexdigest()
            result = {
                "ruleId": code,
                "ruleIndex": rule_indexes[code],
                "level": sev_map.get(severity, "warning"),
                "message": {
                    "text": full_msg
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": artifact_uri,
                                "uriBaseId": "%SRCROOT%"
                            },
                            "region": {
                                "startLine": line,
                                "startColumn": col
                            }
                        }
                    }
                ],
                "partialFingerprints": {
                    "pycheck/v1": fingerprint
                }
            }
            if "notebook_cell" in d:
                result["properties"] = {
                    "notebookCell": d["notebook_cell"],
                    "notebookCellLine": d.get("notebook_cell_line", line),
                }
            sarif_results.append(result)

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PyCheck",
                        "semanticVersion": version,
                        "informationUri": "https://github.com/neuronlabs-ai/pycheck",
                        "rules": sarif_rules,
                    }
                },
                "automationDetails": {"id": "pycheck"},
                "originalUriBaseIds": {
                    "%SRCROOT%": {"uri": Path.cwd().as_uri().rstrip("/") + "/"}
                },
                "results": sarif_results,
            }
        ],
    }


def format_github_action_annotation(file_path: str, diag: Dict[str, Any]) -> str:
    """Format a single diagnostic as a GitHub Actions workflow annotation."""
    sev = diag.get("severity", "warning")
    cmd = "error" if sev == "error" else ("warning" if sev == "warning" else "notice")
    rel_path = os.path.relpath(file_path).replace("\\", "/")
    line = diag.get("line", 1)
    col = max(1, diag.get("col", 0) + 1)
    code = diag.get("code", "PYCHECK")
    msg = diag.get("message", "")
    suggestion = diag.get("suggestion") or diag.get("help", "")
    full_msg = f"{msg} | Suggestion: {suggestion}" if suggestion else msg
    # GitHub actions workflow command escaping: newlines to %0A, % to %25, \r to %0D
    full_msg = full_msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    escaped_path = rel_path.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")
    escaped_code = code.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")
    return f"::{cmd} file={escaped_path},line={line},col={col},title={escaped_code}::{full_msg}"
