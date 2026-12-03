"""
PyCheck Analyzer — ML Safety Static Analysis Engine
Uses a rule registry + taint flow analysis to detect temporal leaks,
causal confusion, and uncertainty bugs in Python ML scripts.
"""

import ast
import sys
import json
import tokenize
from typing import List, Tuple, Optional, Set

from pycheck.rules import ALL_RULES, RULES_BY_CODE, AnalysisContext, Diagnostic
from pycheck.flow import TaintTracker


class PyCheckAnalyzer(ast.NodeVisitor):
    """
    AST visitor that runs all registered rules against each node.
    Also tracks loop context for loop-aware rules.
    """
    
    def __init__(self, source_lines: List[str], filepath: str):
        self.ctx = AnalysisContext(source_lines, filepath)
        self.diagnostics: List[Diagnostic] = []
        self.rules = ALL_RULES
    
    def _run_rules(self, node: ast.AST):
        """Run all rules against a single AST node."""
        for rule in self.rules:
            results = rule.check_node(node, self.ctx)
            self.diagnostics.extend(results)
    
    def generic_visit(self, node):
        """Override to run rules on every node."""
        self._run_rules(node)
        super().generic_visit(node)

    def visit_Assign(self, node):
        """Track literal constant assignments for constant folding / alias analysis."""
        for target in node.targets:
            if isinstance(target, ast.Name):
                val = None
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (int, float)):
                    val = node.value.value
                elif isinstance(node.value, ast.UnaryOp) and isinstance(node.value.op, ast.USub):
                    if isinstance(node.value.operand, ast.Constant) and isinstance(node.value.operand.value, (int, float)):
                        val = -node.value.operand.value
                if val is not None:
                    self.ctx.constants[target.id] = val
                self.ctx.assignments[target.id] = node.value
        self._run_rules(node)
        self.generic_visit(node)
    
    def visit_For(self, node):
        """Track loop context for rules that need it."""
        old_in_loop = self.ctx.in_loop
        old_loop_var = self.ctx.loop_var
        
        self.ctx.in_loop = True
        if isinstance(node.target, ast.Name):
            self.ctx.loop_var = node.target.id
        
        self._run_rules(node)
        # Visit body with loop context
        for child in ast.iter_child_nodes(node):
            self.visit(child)
        
        self.ctx.in_loop = old_in_loop
        self.ctx.loop_var = old_loop_var
    
    def visit_While(self, node):
        """Track loop context."""
        old_in_loop = self.ctx.in_loop
        self.ctx.in_loop = True
        
        self._run_rules(node)
        for child in ast.iter_child_nodes(node):
            self.visit(child)
        
        self.ctx.in_loop = old_in_loop



def parse_suppressions(source_lines: List[str]) -> dict:
    """
    Parse inline and line-above suppression comments:
    # pycheck: ignore[T001, C002] reason: ...
    # pycheck: ignore
    # noqa: T001
    """
    import re
    suppressions = {}
    pattern = re.compile(
        r'#\s*(?:pycheck:\s*ignore(?:\[([a-zA-Z0-9,\s]+)\])?|noqa(?::\s*([a-zA-Z0-9,\s]+))?)',
        re.IGNORECASE
    )
    for lineno, line in enumerate(source_lines, start=1):
        match = pattern.search(line)
        if match:
            rules_str = match.group(1) or match.group(2)
            codes = {c.strip().upper() for c in rules_str.split(',') if c.strip()} if rules_str else {'ALL'}
            suppressions.setdefault(lineno, set()).update(codes)
            # If the comment is on its own standalone line, also apply to the next code line
            if line.strip().startswith('#') and lineno + 1 <= len(source_lines):
                suppressions.setdefault(lineno + 1, set()).update(codes)
    return suppressions


def _ast_column_to_character_column(source_line: str, byte_column: int) -> int:
    """Convert CPython's UTF-8 byte offset to a Unicode character offset."""
    prefix = source_line.encode('utf-8')[:max(0, byte_column)]
    return len(prefix.decode('utf-8', errors='ignore'))

def analyze_code(source: str, filepath: str = "<string>",
                 ignore: Optional[Set[str]] = None,
                 select: Optional[Set[str]] = None) -> Tuple[List[dict], List[str]]:
    """
    Analyze Python source code for ML safety issues.
    Returns (diagnostics_list, source_lines).
    """
    source_lines = source.split('\n')
    tree = ast.parse(source, filename=filepath)
    # Link parent references across the AST for sink-gated rule analysis
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child.parent = parent
    
    # Phase 1: Data flow taint & provenance analysis
    tracker = TaintTracker()
    flow_diagnostics = tracker.analyze(tree, source_lines, filepath=filepath)
    
    # Phase 2: Rule-based AST analysis (with provenance populated in ctx)
    analyzer = PyCheckAnalyzer(source_lines, filepath)
    analyzer.ctx.tree = tree
    analyzer.ctx.tainted_vars = {k: v.reason for k, v in tracker.tainted_vars.items()}
    analyzer.ctx.train_vars = tracker.train_vars
    analyzer.ctx.test_vars = tracker.test_vars
    analyzer.ctx.test_contaminated_vars = tracker.test_contaminated_vars
    analyzer.visit(tree)
    
    # Combine and deduplicate
    all_diagnostics = analyzer.diagnostics + flow_diagnostics
    
    suppressed_map = parse_suppressions(source_lines)

    # Deduplicate and filter suppressed diagnostics
    seen = set()
    unique = []
    for d in all_diagnostics:
        key = (d.line, d.col, d.code, d.message)
        if key not in seen:
            seen.add(key)
            line_suppressed = suppressed_map.get(d.line, set())
            if 'ALL' not in line_suppressed and d.code not in line_suppressed:
                if ignore and d.code in ignore:
                    continue
                if select is not None and d.code not in select:
                    continue
                if 1 <= d.line <= len(source_lines):
                    d.col = _ast_column_to_character_column(source_lines[d.line - 1], d.col)
                unique.append(d)
    
    # Sort by line number
    unique.sort(key=lambda d: (d.line, d.col))
    
    return [d.to_dict() for d in unique], source_lines


def analyze_file(filepath: str,
                 ignore: Optional[Set[str]] = None,
                 select: Optional[Set[str]] = None) -> Tuple[List[dict], List[str]]:
    """
    Analyze a Python (.py) or Jupyter notebook (.ipynb) file for ML safety issues.
    Returns (diagnostics_list, source_lines).
    """
    if filepath.lower().endswith('.ipynb'):
        with open(filepath, 'r', encoding='utf-8-sig') as f:
            nb = json.load(f)
        code_lines = []
        line_origins = {}
        combined_line = 1
        for cell_index, cell in enumerate(nb.get('cells', [])):
            if cell.get('cell_type') == 'code':
                raw = cell.get('source', [])
                if isinstance(raw, str):
                    raw = raw.splitlines(True)
                for cell_line, line in enumerate(raw, start=1):
                    s_line = line.strip()
                    if s_line.startswith('%') or s_line.startswith('!'):
                        code_lines.append(f"# {line}")
                    else:
                        code_lines.append(line)
                    line_origins[combined_line] = (cell_index, cell_line)
                    combined_line += line.count('\n')
                code_lines.append('\n')
                combined_line += 1
        source = "".join(code_lines)
    else:
        # Honor Python source encoding cookies and UTF-8 BOMs (PEP 263).
        with tokenize.open(filepath) as f:
            source = f.read()

    try:
        diagnostics, source_lines = analyze_code(source, filepath=filepath, ignore=ignore, select=select)
    except SyntaxError as error:
        if filepath.lower().endswith('.ipynb'):
            origin = line_origins.get(error.lineno or 1)
            if origin:
                error.notebook_cell, error.notebook_cell_line = origin
        raise

    if filepath.lower().endswith('.ipynb'):
        for diagnostic in diagnostics:
            origin = line_origins.get(diagnostic['line'])
            if origin:
                diagnostic['notebook_cell'], diagnostic['notebook_cell_line'] = origin

    return diagnostics, source_lines


def format_output(filepath: str, diagnostics: List[dict], source_lines: List[str],
                   show_info: bool = False):
    """Format diagnostics as human-readable output."""
    
    # Filter by severity
    if not show_info:
        diagnostics = [d for d in diagnostics if d['severity'] != 'info']
    
    errors = [d for d in diagnostics if d['severity'] == 'error']
    warnings = [d for d in diagnostics if d['severity'] == 'warning']
    infos = [d for d in diagnostics if d['severity'] == 'info']
    
    def safe_print(text):
        try:
            print(text)
        except UnicodeEncodeError:
            print(text.encode('ascii', errors='replace').decode('ascii'))
    
    header_sep = "=" * 65
    line_sep = "-" * 65
    
    safe_print(f"\n{header_sep}")
    safe_print(f"  PyCheck — Python ML Safety Analyzer")
    safe_print(f"  Scanning: {filepath}")
    safe_print(f"  Rules: {len(ALL_RULES)} active")
    safe_print(f"{header_sep}\n")
    
    if not diagnostics:
        safe_print("  [OK] No issues found.\n")
        return
    
    safe_print(f"  {len(errors)} error(s), {len(warnings)} warning(s), {len(infos)} info(s)\n")
    
    for d in diagnostics:
        line_num = d['line']
        
        # Color-like severity prefix
        severity_label = d['severity'].upper()
        safe_print(f"  {severity_label}[{d['code']}]: {d['message']}")
        if 'notebook_cell' in d:
            location = f"{filepath} — cell {d['notebook_cell'] + 1}, line {d['notebook_cell_line']}:{d['col']}"
        else:
            location = f"{filepath}:{line_num}:{d['col']}"
        safe_print(f"  --> {location}")
        
        if 0 < line_num <= len(source_lines):
            line_text = source_lines[line_num - 1]
            safe_print(f"   {line_num:>3} |  {line_text}")
            pointer_start = d['col']
            safe_print(f"       {' ' * pointer_start}^^^^^^^^^^^")
        
        if 'help' in d:
            safe_print(f"       help: {d['help']}")

        if d.get('confidence') in ('medium', 'low'):
            safe_print(
                f"       note: heuristic check ({d['confidence']} confidence) — "
                f"may be a false positive depending on split/domain context; inspect closely or use # pycheck: ignore[{d['code']}]"
            )

        safe_print("")

    heuristic_codes = sorted({d['code'] for d in diagnostics if d.get('confidence') in ('medium', 'low')})
    safe_print(f"{line_sep}")
    safe_print(f"  Summary: {len(errors)} error(s), {len(warnings)} warning(s), {len(infos)} info(s)")
    if errors:
        safe_print(f"  Review these {len(errors)} error-level finding(s) before relying on this pipeline")
    elif warnings:
        safe_print(f"  Review these {len(warnings)} warning-level finding(s)")
    if heuristic_codes:
        joined = ", ".join(heuristic_codes)
        safe_print(f"  Caution: heuristic rule(s) [{joined}] can flag valid code in non-ML/reporting contexts — verify flagged lines closely.")
    safe_print(f"  --> PyCheck Documentation & CI/CD: https://github.com/neuronlabs-ai/pycheck")
    safe_print(f"{line_sep}\n")
