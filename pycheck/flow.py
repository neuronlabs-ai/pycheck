"""
PyCheck Data Flow Engine — Taint Propagation Analysis
Tracks how data flows through assignments, function returns, and method chains
to detect when future-tainted data reaches training/prediction sinks.
"""

import ast
import os
import json
import hashlib
import tokenize
from typing import Any, Dict, Set, List, Optional, Tuple
from pycheck.rules import Diagnostic


# Cache parsed AST + symbol summary keyed by (normalized_path, mtime_ns, size)
# so scanning large multi-file repos does not re-parse shared modules N times.
_MODULE_SYMBOL_CACHE: Dict[Tuple[str, int, int], Tuple[ast.AST, Dict[str, Any]]] = {}


class TaintSource:
    """Represents a source of tainted (future-leaked) data."""
    def __init__(self, var_name: str, reason: str, line: int, col: int):
        self.var_name = var_name
        self.reason = reason
        self.line = line
        self.col = col


class TaintTracker:
    """
    Tracks taint propagation and partition data provenance through Python AST.
    
    Taint sources: shift(-n), bfill(), future column access, etc.
    Provenance sources: train_test_split, temporal slicing, cross-validation splits.
    Contamination: concatenating or reassigning train data with test partitions.
    Sinks: .fit(), .fit_transform(), model training calls.
    
    Emits:
      - F001: Future-tainted data flows into sinks
      - F002: Test partition or contaminated data flows into training sinks
    """
    
    _artifact_taints: Dict[str, str] = {}
    _artifact_contaminations: Dict[str, str] = {}
    _artifact_hashes: Dict[str, str] = {}
    _artifact_mtimes: Dict[str, float] = {}

    @classmethod
    def clear_artifacts(cls):
        """Reset persistent serialized artifact taint lineage."""
        cls._artifact_taints.clear()
        cls._artifact_contaminations.clear()
        cls._artifact_hashes.clear()
        cls._artifact_mtimes.clear()

    @classmethod
    def register_artifact(cls, path: str, taint: Optional[str] = None, contamination: Optional[str] = None,
                          sha256: Optional[str] = None, mtime: Optional[float] = None):
        """Explicitly register lineage taint, contamination, and cryptographic seals for a serialized artifact."""
        base = os.path.basename(path)
        if taint:
            cls._artifact_taints[path] = taint
            cls._artifact_taints[base] = taint
        if contamination:
            cls._artifact_contaminations[path] = contamination
            cls._artifact_contaminations[base] = contamination
        if sha256:
            cls._artifact_hashes[path] = sha256
            cls._artifact_hashes[base] = sha256
        if mtime:
            cls._artifact_mtimes[path] = mtime
            cls._artifact_mtimes[base] = mtime

    def __init__(self):
        self.tainted_vars: Dict[str, TaintSource] = {}
        self.diagnostics: List[Diagnostic] = []
        self.constants: Dict[str, any] = {}
        
        # Partition provenance tracking
        self.train_vars: Set[str] = set()
        self.test_vars: Set[str] = set()
        self.test_contaminated_vars: Dict[str, str] = {}
        self.aliases: Dict[str, str] = {}
        self.functions: Dict[str, ast.FunctionDef] = {}
        self.classes: Dict[str, ast.ClassDef] = {}
        self.instance_classes: Dict[str, str] = {}
        self._active_call_stack: Set[str] = set()
        self.filepath: str = "<string>"
        self.train_markers = ('_train', 'train_', 'x_train', 'y_train', 'x_tr', 'y_tr', '_trn', 'trn_', 'train_df', 'train_data', 'train_set')
        self.test_markers = ('_test', 'test_', 'x_test', 'y_test', 'x_val', 'y_val', '_val', 'val_', '_eval', 'eval_', 'holdout', 'validation', 'test_df', 'test_data', 'test_set')
    
    def analyze(self, tree: ast.AST, source_lines: List[str], filepath: str = "<string>") -> List[Diagnostic]:
        """Run taint and provenance analysis on a full AST."""
        self.filepath = filepath
        self.tainted_vars.clear()
        self.diagnostics.clear()
        self.constants.clear()
        self.train_vars.clear()
        self.test_vars.clear()
        self.test_contaminated_vars.clear()
        self.aliases.clear()
        self.functions.clear()
        self.classes.clear()
        self.instance_classes.clear()
        self._active_call_stack.clear()
        
        # Two-pass analysis:
        # Pass 1: Identify taint & provenance sources, follow reassignments and combinations
        # Pass 2: Detect sensitive sinks
        self._collect_taints(tree)
        self._check_sinks(tree)
        
        return self.diagnostics
    
    def _iter_statements(self, node: ast.AST):
        """Yield statements recursively in source code execution order."""
        if hasattr(node, 'body') and isinstance(node.body, list):
            for stmt in node.body:
                yield stmt
                yield from self._iter_statements(stmt)
        if hasattr(node, 'orelse') and isinstance(node.orelse, list):
            for stmt in node.orelse:
                yield stmt
                yield from self._iter_statements(stmt)
        if hasattr(node, 'handlers') and isinstance(node.handlers, list):
            for h in node.handlers:
                yield from self._iter_statements(h)
        if hasattr(node, 'finalbody') and isinstance(node.finalbody, list):
            for stmt in node.finalbody:
                yield stmt
                yield from self._iter_statements(stmt)

    def _extract_constant(self, expr):
        if isinstance(expr, ast.Constant) and isinstance(expr.value, (int, float)):
            return expr.value
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub):
            if isinstance(expr.operand, ast.Constant) and isinstance(expr.operand.value, (int, float)):
                return -expr.operand.value
        return None

    def _is_negative_period(self, expr) -> bool:
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub):
            return True
        if isinstance(expr, ast.Constant) and isinstance(expr.value, (int, float)) and expr.value < 0:
            return True
        if isinstance(expr, ast.Name):
            val = self.constants.get(expr.id)
            if val is not None and isinstance(val, (int, float)) and val < 0:
                return True
        return False

    def _index_imported_functions(
        self,
        tree: ast.AST,
        base_dir: str,
        visited_files: Optional[Set[str]] = None,
        parsed_cache: Optional[Dict[str, Tuple[ast.AST, Dict[str, Any]]]] = None,
        _depth: int = 0,
        _max_depth: int = 4,
        _max_files: int = 60,
    ):
        """Discover and index FunctionDefs and ClassDefs from locally imported modules."""
        is_root = visited_files is None
        if visited_files is None:
            visited_files = set()
        if parsed_cache is None:
            parsed_cache = {}

        if self.filepath and self.filepath != "<string>":
            visited_files.add(os.path.normcase(os.path.abspath(self.filepath)))

        if _depth > _max_depth or len(visited_files) >= _max_files:
            return

        candidate_dirs = [base_dir]
        src_dir = os.path.join(base_dir, "src")
        if os.path.isdir(src_dir):
            candidate_dirs.append(src_dir)
        parent_dir = os.path.dirname(base_dir)
        if parent_dir and parent_dir != base_dir and not parent_dir.endswith((':\\', ':/')):
            candidate_dirs.append(parent_dir)

        for n in ast.walk(tree):
            targets = []
            if isinstance(n, ast.Import):
                for alias in n.names:
                    parts = alias.name.split('.')
                    targets.append((alias.asname or alias.name, parts, None))
            elif isinstance(n, ast.ImportFrom):
                if n.level and n.level > 0:
                    cur = base_dir
                    for _ in range(n.level - 1):
                        cur = os.path.dirname(cur)
                    if n.module:
                        parts = n.module.split('.')
                        for alias in n.names:
                            targets.append((alias.asname or alias.name, parts, alias.name))
                    else:
                        for alias in n.names:
                            targets.append((alias.asname or alias.name, [alias.name], None))
                elif n.module:
                    parts = n.module.split('.')
                    for alias in n.names:
                        targets.append((alias.asname or alias.name, parts, alias.name))
                        targets.append((alias.asname or alias.name, parts + [alias.name], None))

            for alias_name, parts, specific_fn in targets:
                if len(visited_files) >= _max_files:
                    break
                for c_dir in candidate_dirs:
                    rel_base = os.path.join(c_dir, *parts)
                    candidates_paths = [rel_base + ".py", os.path.join(rel_base, "__init__.py")]
                    for py_p in candidates_paths:
                        if not os.path.isfile(py_p):
                            continue
                        norm_p = os.path.normcase(os.path.abspath(py_p))
                        cached = parsed_cache.get(norm_p)
                        if cached is None:
                            try:
                                st = os.stat(py_p)
                                cache_key = (norm_p, st.st_mtime_ns, st.st_size)
                            except OSError:
                                continue
                            cached = _MODULE_SYMBOL_CACHE.get(cache_key)
                            if cached is None:
                                try:
                                    with tokenize.open(py_p) as fp:
                                        mod_ast = ast.parse(fp.read(), filename=py_p)
                                except Exception:
                                    continue
                                mod_classes: List[Tuple[ast.ClassDef, List[ast.FunctionDef]]] = []
                                mod_funcs: List[ast.FunctionDef] = []
                                for node in ast.walk(mod_ast):
                                    if isinstance(node, ast.ClassDef):
                                        methods = [sub for sub in ast.walk(node) if isinstance(sub, ast.FunctionDef)]
                                        mod_classes.append((node, methods))
                                    elif isinstance(node, ast.FunctionDef):
                                        mod_funcs.append(node)
                                summary = {"classes": mod_classes, "funcs": mod_funcs}
                                cached = (mod_ast, summary)
                                if len(_MODULE_SYMBOL_CACHE) > 2000:
                                    _MODULE_SYMBOL_CACHE.clear()
                                _MODULE_SYMBOL_CACHE[cache_key] = cached
                            parsed_cache[norm_p] = cached

                        mod_ast, summary = cached
                        mod_name = parts[-1]
                        for c_node, methods in summary["classes"]:
                            self.classes[c_node.name] = c_node
                            if alias_name and alias_name != c_node.name:
                                self.classes[alias_name] = c_node
                                self.classes[f"{alias_name}.{c_node.name}"] = c_node
                            if specific_fn is None or c_node.name == specific_fn:
                                for sub_node in methods:
                                    self.functions[sub_node.name] = sub_node
                                    self.functions[f"{c_node.name}.{sub_node.name}"] = sub_node
                                    if alias_name:
                                        self.functions[f"{alias_name}.{sub_node.name}"] = sub_node
                                        self.functions[f"{alias_name}.{c_node.name}.{sub_node.name}"] = sub_node

                        for fn_node in summary["funcs"]:
                            if specific_fn is None or fn_node.name == specific_fn:
                                self.functions[fn_node.name] = fn_node
                                self.functions[f"{mod_name}.{fn_node.name}"] = fn_node
                                if alias_name:
                                    self.functions[f"{alias_name}.{fn_node.name}"] = fn_node
                                    if specific_fn and alias_name != fn_node.name:
                                        self.functions[alias_name] = fn_node

                        # Recursive indexing with cycle, depth, and fan-out prevention
                        if norm_p not in visited_files and _depth < _max_depth and len(visited_files) < _max_files:
                            visited_files.add(norm_p)
                            self._index_imported_functions(
                                mod_ast,
                                os.path.dirname(norm_p),
                                visited_files=visited_files,
                                parsed_cache=parsed_cache,
                                _depth=_depth + 1,
                                _max_depth=_max_depth,
                                _max_files=_max_files,
                            )

        # Resolve class inheritance ONCE at the top level (avoids O(N * C^2) re-walks)
        if is_root and self.classes:
            class_methods_cache: Dict[str, List[ast.FunctionDef]] = {}
            for c_name, c_node in list(self.classes.items()):
                for base in c_node.bases:
                    b_name = base.id if isinstance(base, ast.Name) else (base.attr if isinstance(base, ast.Attribute) else None)
                    if b_name and b_name in self.classes:
                        if b_name not in class_methods_cache:
                            class_methods_cache[b_name] = [
                                sub_node for sub_node in ast.walk(self.classes[b_name])
                                if isinstance(sub_node, ast.FunctionDef)
                            ]
                        for sub_node in class_methods_cache[b_name]:
                            self.functions.setdefault(f"{c_name}.{sub_node.name}", sub_node)
                            self.functions.setdefault(sub_node.name, sub_node)

    def _collect_taints(self, tree: ast.AST):
        """Pass 1: Walk the AST, index helper functions, track taint and provenance."""
        # Index helper functions from locally imported modules
        if self.filepath and self.filepath != "<string>" and os.path.isfile(self.filepath):
            self._index_imported_functions(tree, os.path.dirname(os.path.abspath(self.filepath)))

        # Also load lineage manifest if present in project dir
        if self.filepath and self.filepath != "<string>":
            manifest_path = os.path.join(os.path.dirname(os.path.abspath(self.filepath)), ".pycheck_lineage.json")
            if os.path.isfile(manifest_path):
                try:
                    with open(manifest_path, encoding='utf-8') as fp:
                        lineage_data = json.load(fp)
                        artifacts_map = lineage_data.get("artifacts", {})
                        for art, meta in artifacts_map.items():
                            if isinstance(meta, dict):
                                self.register_artifact(
                                    art,
                                    taint=meta.get("taint"),
                                    contamination=meta.get("contamination"),
                                    sha256=meta.get("sha256"),
                                    mtime=meta.get("mtime")
                                )
                            elif isinstance(meta, str):
                                self.register_artifact(art, taint=meta)
                        for art, t in lineage_data.get("taints", {}).items():
                            self.register_artifact(art, taint=t)
                        for art, c in lineage_data.get("contaminations", {}).items():
                            self.register_artifact(art, contamination=c)
                except Exception:
                    pass

        # Index helper functions and classes defined in the current AST
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                self.classes[node.name] = node
                for sub_node in ast.walk(node):
                    if isinstance(sub_node, ast.FunctionDef):
                        self.functions[sub_node.name] = sub_node
                        self.functions[f"{node.name}.{sub_node.name}"] = sub_node
            elif isinstance(node, ast.FunctionDef):
                self.functions[node.name] = node

        # Resolve local class inheritance
        for c_name, c_node in list(self.classes.items()):
            for base in c_node.bases:
                b_name = base.id if isinstance(base, ast.Name) else (base.attr if isinstance(base, ast.Attribute) else None)
                if b_name and b_name in self.classes:
                    base_cls = self.classes[b_name]
                    for sub_node in ast.walk(base_cls):
                        if isinstance(sub_node, ast.FunctionDef):
                            self.functions.setdefault(f"{c_name}.{sub_node.name}", sub_node)
                            self.functions.setdefault(sub_node.name, sub_node)

        # Extract literal constants
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        val = self._extract_constant(node.value)
                        if val is not None:
                            self.constants[target.id] = val

        # Linear traversal of statements for data-flow & provenance propagation
        for stmt in self._iter_statements(tree):
            if isinstance(stmt, ast.Assign):
                # 1. Check for split calls (train_test_split)
                if isinstance(stmt.value, ast.Call):
                    call_name = self._get_call_name(stmt.value)
                    if call_name == 'train_test_split':
                        for target in stmt.targets:
                            if isinstance(target, (ast.Tuple, ast.List)):
                                names = [self._get_var_name(e) for e in target.elts]
                                if len(names) >= 4:
                                    if names[0]: self.train_vars.add(names[0])
                                    if names[1]: self.test_vars.add(names[1])
                                    if names[2]: self.train_vars.add(names[2])
                                    if names[3]: self.test_vars.add(names[3])
                                elif len(names) >= 2:
                                    if names[0]: self.train_vars.add(names[0])
                                    if names[1]: self.test_vars.add(names[1])

                # Instance instantiation tracking
                if isinstance(stmt.value, ast.Call):
                    c_name = self._get_call_name(stmt.value)
                    if c_name in self.classes or any(k.endswith(f".{c_name}") for k in self.classes):
                        for target in stmt.targets:
                            t_name = self._get_var_name(target)
                            if t_name:
                                self.instance_classes[t_name] = c_name

                # Tuple/list unpacking from helper function returns (mixed clean/tainted returns)
                for target in stmt.targets:
                    if isinstance(target, (ast.Tuple, ast.List)) and isinstance(stmt.value, ast.Call):
                        func_name = None
                        if isinstance(stmt.value.func, ast.Name):
                            func_name = stmt.value.func.id
                        elif isinstance(stmt.value.func, ast.Attribute):
                            if isinstance(stmt.value.func.value, ast.Name):
                                inst_var = stmt.value.func.value.id
                                if inst_var in self.instance_classes:
                                    func_name = f"{self.instance_classes[inst_var]}.{stmt.value.func.attr}"
                                else:
                                    func_name = f"{inst_var}.{stmt.value.func.attr}"
                            if not func_name or func_name not in self.functions:
                                func_name = stmt.value.func.attr
                        
                        if func_name and func_name in self.functions:
                            f_def = self.functions[func_name]
                            ret_tuples = [n for n in ast.walk(f_def) if isinstance(n, ast.Return) and isinstance(n.value, (ast.Tuple, ast.List)) and len(n.value.elts) == len(target.elts)]
                            if ret_tuples:
                                ret = ret_tuples[0]
                                local_taints = {}
                                local_contams = {}
                                for f_stmt in self._iter_statements(f_def):
                                    if isinstance(f_stmt, ast.Assign):
                                        lt = self._expr_taint(f_stmt.value)
                                        lc = self._expr_contains_test(f_stmt.value)
                                        for ltgt in f_stmt.targets:
                                            ltgt_name = self._get_var_name(ltgt)
                                            if ltgt_name:
                                                if lt: local_taints[ltgt_name] = lt
                                                if lc: local_contams[ltgt_name] = lc

                                for idx, t_elt in enumerate(target.elts):
                                    var_name = self._get_var_name(t_elt)
                                    if not var_name:
                                        continue
                                    r_elt = ret.value.elts[idx]
                                    r_name = self._get_var_name(r_elt)

                                    elt_taint = self._expr_taint(r_elt) or (local_taints.get(r_name) if r_name else None)
                                    if elt_taint:
                                        self.tainted_vars[var_name] = TaintSource(
                                            var_name, f"element {idx} of '{func_name}()' ({elt_taint})", stmt.lineno, stmt.col_offset
                                        )
                                    
                                    elt_contam = self._expr_contains_test(r_elt) or (local_contams.get(r_name) if r_name else None)
                                    if elt_contam:
                                        self.test_contaminated_vars[var_name] = f"element {idx} of '{func_name}()' ({elt_contam})"
                                        self.train_vars.discard(var_name)

                # 2. Check for temporal slicing splits: df[:split_point] vs df[split_point:]
                if isinstance(stmt.value, ast.Subscript):
                    sl = stmt.value.slice
                    if isinstance(sl, ast.Slice):
                        for target in stmt.targets:
                            t_name = self._get_var_name(target)
                            if t_name:
                                if sl.lower is None or (isinstance(sl.lower, ast.Constant) and sl.lower.value == 0):
                                    if sl.upper is not None:
                                        self.train_vars.add(t_name)
                                elif sl.upper is None and sl.lower is not None:
                                    self.test_vars.add(t_name)
                    elif isinstance(sl, ast.Name):
                        for target in stmt.targets:
                            t_name = self._get_var_name(target)
                            if t_name:
                                if sl.id in self.train_vars or any(m in sl.id.lower() for m in self.train_markers):
                                    self.train_vars.add(t_name)
                                elif sl.id in self.test_vars or any(m in sl.id.lower() for m in self.test_markers):
                                    self.test_vars.add(t_name)
                    elif isinstance(sl, ast.Compare):
                        # Detect semantic filtering: df[df['date'] > cutoff] vs df[df['date'] < cutoff]
                        if len(sl.ops) == 1:
                            op = sl.ops[0]
                            temporal_hints = ('date', 'time', 'timestamp', 'year', 'day', 'dt', 'ts', 'cutoff', 'split')
                            comp_str = ast.dump(sl).lower()
                            if any(h in comp_str for h in temporal_hints):
                                for target in stmt.targets:
                                    t_name = self._get_var_name(target)
                                    if t_name:
                                        if isinstance(op, (ast.Gt, ast.GtE)):
                                            self.test_vars.add(t_name)
                                            self.train_vars.discard(t_name)
                                            self.test_contaminated_vars[t_name] = "partition filtered with future condition (date > cutoff)"
                                        elif isinstance(op, (ast.Lt, ast.LtE)):
                                            self.train_vars.add(t_name)
                                            self.test_vars.discard(t_name)
                                            self.test_contaminated_vars.pop(t_name, None)
                elif isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == 'query':
                    if len(stmt.value.args) >= 1 and isinstance(stmt.value.args[0], ast.Constant) and isinstance(stmt.value.args[0].value, str):
                        q_str = stmt.value.args[0].value.lower()
                        temporal_hints = ('date', 'time', 'timestamp', 'year', 'day', 'dt', 'ts', 'cutoff', 'split')
                        if any(h in q_str for h in temporal_hints):
                            for target in stmt.targets:
                                t_name = self._get_var_name(target)
                                if t_name:
                                    if '>' in q_str:
                                        self.test_vars.add(t_name)
                                        self.train_vars.discard(t_name)
                                        self.test_contaminated_vars[t_name] = "partition filtered via .query() with future condition"
                                    elif '<' in q_str:
                                        self.train_vars.add(t_name)
                                        self.test_vars.discard(t_name)
                                        self.test_contaminated_vars.pop(t_name, None)

                # 3. Register naming evidence
                for target in stmt.targets:
                    t_name = self._get_var_name(target)
                    if t_name:
                        t_lower = t_name.lower()
                        if any(m in t_lower for m in self.train_markers) and t_name not in self.test_contaminated_vars and t_name not in self.test_vars:
                            self.train_vars.add(t_name)
                        elif any(m in t_lower for m in self.test_markers):
                            self.test_vars.add(t_name)

                # 4. Standard future-shift / bfill taint check
                self._check_assignment_taint(stmt)

                # 5. Check test contamination propagation
                contamination = self._expr_contains_test(stmt.value)
                for target in stmt.targets:
                    t_name = self._get_var_name(target)
                    if not t_name:
                        continue
                    if contamination:
                        self.test_contaminated_vars[t_name] = contamination
                        self.train_vars.discard(t_name)
                    else:
                        # Follow aliases
                        src_name = self._get_var_name(stmt.value)
                        if src_name:
                            self.aliases[t_name] = src_name
                            if src_name in self.test_contaminated_vars:
                                self.test_contaminated_vars[t_name] = f"alias of contaminated '{src_name}' ({self.test_contaminated_vars[src_name]})"
                                self.train_vars.discard(t_name)
                            elif src_name in self.test_vars:
                                self.test_vars.add(t_name)
                            elif src_name in self.train_vars and t_name not in self.test_contaminated_vars:
                                self.train_vars.add(t_name)
                        if t_name not in self.test_contaminated_vars and t_name not in self.test_vars:
                            has_train_key = any(
                                isinstance(n, ast.Subscript)
                                and isinstance(n.slice, ast.Constant)
                                and isinstance(n.slice.value, str)
                                and any(m in n.slice.value.lower() for m in self.train_markers)
                                for n in ast.walk(stmt.value)
                            )
                            uses_train_var = any(
                                isinstance(n, ast.Name) and n.id in self.train_vars
                                for n in ast.walk(stmt.value)
                            )
                            uses_test_var = any(
                                (isinstance(n, ast.Name) and n.id in self.test_vars)
                                or (isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant)
                                    and isinstance(n.slice.value, str)
                                    and any(m in n.slice.value.lower() for m in self.test_markers))
                                for n in ast.walk(stmt.value)
                            )
                            if (has_train_key or uses_train_var) and not uses_test_var:
                                self.train_vars.add(t_name)

            elif isinstance(stmt, ast.AugAssign):
                self._check_augassign_taint(stmt)
                contamination = self._expr_contains_test(stmt.value)
                t_name = self._get_var_name(stmt.target)
                if t_name and contamination:
                    self.test_contaminated_vars[t_name] = f"augmented assignment ({type(stmt.op).__name__}) with {contamination}"
                    self.train_vars.discard(t_name)

            elif isinstance(stmt, ast.For):
                if isinstance(stmt.iter, ast.Call) and self._get_call_name(stmt.iter) in ('split',):
                    if isinstance(stmt.target, (ast.Tuple, ast.List)) and len(stmt.target.elts) == 2:
                        idx0 = self._get_var_name(stmt.target.elts[0])
                        idx1 = self._get_var_name(stmt.target.elts[1])
                        if idx0: self.train_vars.add(idx0)
                        if idx1: self.test_vars.add(idx1)

    def _check_assignment_taint(self, node: ast.Assign):
        """Check if an assignment creates or propagates a taint."""
        # Get the taint from the RHS
        taint_reason = self._expr_taint(node.value)
        if taint_reason is None:
            return
        
        # Mark all LHS targets as tainted
        for target in node.targets:
            var_name = self._get_var_name(target)
            if var_name:
                self.tainted_vars[var_name] = TaintSource(
                    var_name, taint_reason, node.lineno, node.col_offset)
                # If assigning a tainted variable (e.g. df['feat'] = label) into a non-target column, flag immediately
                # (Skip if RHS is a direct shift/call already flagged by T-rules to preserve single-rule suppression precision)
                if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
                    col_name = target.slice.value
                    target_markers = {'target', 'y', 'label', 'next_close', 'next_price', 'future_return'}
                    if not self._is_target_name(col_name) and not any(m in col_name.lower() for m in target_markers):
                        is_direct_shift_call = isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute) and node.value.func.attr in ('shift', 'roll', 'pct_change', 'diff')
                        if not is_direct_shift_call:
                            self.diagnostics.append(Diagnostic(
                                node.lineno, node.col_offset, "error", "F001",
                                f"Future-tainted variable assigned to feature column '{col_name}': {taint_reason}",
                                "Do not store future outcomes or labels in feature columns"))
                elif isinstance(target, ast.Name):
                    target_markers = {'target', 'y', 'label', 'next_close', 'next_price', 'future_return'}
                    feature_markers = {'feat', 'feats', 'feature', 'features', 'predictors', 'signals', 'x', 'x_train', 'x_test'}
                    v_low = var_name.lower()
                    base_v = v_low.split('_')[0]
                    if (v_low in feature_markers or base_v in feature_markers) and not any(m in v_low for m in target_markers):
                        is_direct_shift_call = isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute) and node.value.func.attr in ('shift', 'roll', 'pct_change', 'diff')
                        if not is_direct_shift_call:
                            self.diagnostics.append(Diagnostic(
                                node.lineno, node.col_offset, "error", "F001",
                                f"Future-tainted variable assigned to feature '{var_name}': {taint_reason}",
                                "Do not use future outcomes or labels to construct feature variables"))
    
    def _check_augassign_taint(self, node: ast.AugAssign):
        """Check if an augmented assignment (+=, etc.) propagates taint."""
        taint_reason = self._expr_taint(node.value)
        if taint_reason:
            var_name = self._get_var_name(node.target)
            if var_name:
                self.tainted_vars[var_name] = TaintSource(
                    var_name, taint_reason, node.lineno, node.col_offset)
    
    def _expr_taint(self, node: ast.AST) -> Optional[str]:
        """
        Determine if an expression produces tainted data.
        Returns the taint reason string, or None if clean.
        """
        if node is None:
            return None

        # Container propagation: [features, target], (features, target), {'feat': feature}
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for elt in node.elts:
                t = self._expr_taint(elt)
                if t:
                    return t
        if isinstance(node, ast.Dict):
            for val in node.values:
                t = self._expr_taint(val)
                if t:
                    return t

        if isinstance(node, ast.Call):
            return self._call_taint(node)
        
        if isinstance(node, ast.Name):
            # Propagation: if RHS is a tainted variable, the assignment is tainted
            if node.id in self.tainted_vars:
                return f"derived from tainted variable '{node.id}' ({self.tainted_vars[node.id].reason})"
            # Check if this variable contains future-tainted columns (e.g. features['next'] = next_tok)
            col_taints = [v.reason for k, v in self.tainted_vars.items() if k.startswith(f"{node.id}.")]
            if col_taints:
                return f"'{node.id}' contains future-tainted column ({col_taints[0]})"
        
        if isinstance(node, ast.BinOp):
            # Binary operations propagate taint from either operand
            left_taint = self._expr_taint(node.left)
            right_taint = self._expr_taint(node.right)
            return left_taint or right_taint
        
        if isinstance(node, ast.Subscript):
            obj_name = self._get_var_name(node.value)

            # --- Column-level dataflow: when accessing specific columns by name,
            # only propagate taint from THAT column, not from sibling columns.
            # This prevents df['safe_col'] from being flagged just because
            # df['tainted_col'] exists. ---

            if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                col = node.slice.value
                col_lower = col.lower()

                # 1. Check if this specific column is tainted
                if obj_name and f"{obj_name}.{col}" in self.tainted_vars:
                    return f"column '{col}' is tainted: {self.tainted_vars[f'{obj_name}.{col}'].reason}"

                # 2. Check future-named columns
                future_cols = {'future_price', 'future_return', 'next_close', 'next_price',
                               'next_day', 'tomorrow', 'price_change_next_day', 'future_avg_price'}
                if any(f in col_lower for f in future_cols):
                    return f"accessing future-named column '{col}'"

                # 3. Propagate only DIRECT variable-level taint (e.g. df = tainted.shift(-1)),
                #    NOT column-derived taint from sibling columns
                if obj_name and obj_name in self.tainted_vars:
                    return self.tainted_vars[obj_name].reason
                return None

            if isinstance(node.slice, (ast.List, ast.Tuple)):
                # Multi-column access: check each column individually
                for elt in node.slice.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        col = elt.value
                        if obj_name and f"{obj_name}.{col}" in self.tainted_vars:
                            return f"column '{col}' is tainted: {self.tainted_vars[f'{obj_name}.{col}'].reason}"
                # Only propagate direct variable-level taint
                if obj_name and obj_name in self.tainted_vars:
                    return self.tainted_vars[obj_name].reason
                return None

            # Non-column subscript (numeric index, slice, variable): propagate all parent taints
            val_taint = self._expr_taint(node.value)
            if val_taint:
                return val_taint
        
        if isinstance(node, ast.Attribute):
            return self._expr_taint(node.value)
        
        return None
    
    def _call_taint(self, node: ast.Call) -> Optional[str]:
        """Check if a function call produces tainted output."""
        call_name = self._get_call_name(node)
        deserialization_methods = {'read_parquet', 'read_csv', 'read_feather', 'read_pickle', 'read_table', 'read_hdf', 'read_sql', 'load'}
        if call_name in deserialization_methods:
            art_name = None
            if node.args:
                if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    art_name = node.args[0].value
                elif isinstance(node.args[0], ast.Name) and node.args[0].id in self.constants:
                    art_name = str(self.constants[node.args[0].id])
            if not art_name:
                for kw in node.keywords:
                    if kw.arg in ('path', 'path_or_buf', 'filepath_or_buffer', 'filepath'):
                        if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            art_name = kw.value.value
                        elif isinstance(kw.value, ast.Name) and kw.value.id in self.constants:
                            art_name = str(self.constants[kw.value.id])
            if art_name:
                art_base = os.path.basename(art_name)
                # Check cryptographic SHA-256 seal integrity if artifact exists on disk
                base_dir = os.path.dirname(os.path.abspath(self.filepath)) if (self.filepath and self.filepath != "<string>") else os.getcwd()
                disk_path = art_name if os.path.isabs(art_name) else os.path.join(base_dir, art_name)
                if not os.path.isfile(disk_path) and os.path.isfile(os.path.join(os.getcwd(), art_name)):
                    disk_path = os.path.join(os.getcwd(), art_name)
                
                if os.path.isfile(disk_path):
                    expected_hash = TaintTracker._artifact_hashes.get(art_name) or TaintTracker._artifact_hashes.get(art_base)
                    if expected_hash:
                        try:
                            with open(disk_path, 'rb') as fp_disk:
                                actual_hash = hashlib.sha256(fp_disk.read()).hexdigest()
                            if actual_hash != expected_hash:
                                self.diagnostics.append(Diagnostic(
                                    node.lineno, node.col_offset, "error", "L001",
                                    f"Lineage seal broken: artifact '{art_base}' content hash mismatch (expected {expected_hash[:8]}..., actual {actual_hash[:8]}...). Modified outside PyCheck.",
                                    "Re-run feature pipeline to update lineage manifest"
                                ))
                        except Exception:
                            pass

                if art_name in TaintTracker._artifact_taints:
                    return f"serialized artifact '{art_base}' carries persisted future taint ({TaintTracker._artifact_taints[art_name]})"
                if art_base in TaintTracker._artifact_taints:
                    return f"serialized artifact '{art_base}' carries persisted future taint ({TaintTracker._artifact_taints[art_base]})"

        if call_name in ('concat', 'concatenate', 'vstack', 'hstack', 'append', 'merge', 'join', 'assign', 'DataFrame', 'Series', 'array', 'asarray', 'from_dict'):
            for arg in node.args:
                arg_t = self._expr_taint(arg)
                if arg_t:
                    return f"{call_name}() incorporates {arg_t}"
            for kw in node.keywords:
                kw_t = self._expr_taint(kw.value)
                if kw_t:
                    return f"{call_name}({kw.arg}=...) incorporates {kw_t}"

        if isinstance(node.func, ast.Attribute):
            method = node.func.attr
            
            # Direct taint sources
            if method == 'shift':
                for arg in node.args:
                    if self._is_negative_period(arg):
                        return "shift() with negative period (future access)"
                for kw in node.keywords:
                    if kw.arg == 'periods' and self._is_negative_period(kw.value):
                        return "shift() with negative period (future access)"
            
            if method in ('bfill', 'backfill'):
                return f".{method}() backfills from future values"
            
            if method == 'fillna':
                for kw in node.keywords:
                    if kw.arg == 'method' and isinstance(kw.value, ast.Constant):
                        if kw.value.value in ('bfill', 'backfill'):
                            return f".fillna(method='{kw.value.value}') backfills from future"
            
            if method == 'diff':
                for arg in node.args:
                    if self._is_negative_period(arg):
                        return ".diff() with negative period (future access)"
                for kw in node.keywords:
                    if kw.arg == 'periods' and self._is_negative_period(kw.value):
                        return ".diff() with negative period (future access)"
            
            # Taint propagation through method chains
            obj_taint = self._expr_taint(node.func.value)
            if obj_taint:
                # Most method calls on tainted data produce tainted output
                non_taint_methods = {'shape', 'dtype', 'dtypes', 'columns', 'index',
                                     'describe', 'info', 'head', 'tail', 'len', '__len__'}
                if method not in non_taint_methods:
                    return obj_taint
        
        func_name = None
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                inst_var = node.func.value.id
                if inst_var in self.instance_classes:
                    func_name = f"{self.instance_classes[inst_var]}.{node.func.attr}"
                else:
                    func_name = f"{node.func.value.id}.{node.func.attr}"
            if not func_name or func_name not in self.functions:
                common_std_methods = {'mean', 'std', 'sum', 'min', 'max', 'count', 'head', 'tail',
                                      'fit', 'predict', 'transform', 'items', 'keys', 'values',
                                      'to_csv', 'to_numpy', 'values', 'copy', 'dropna', 'fillna'}
                if node.func.attr in self.functions and node.func.attr not in common_std_methods:
                    func_name = node.func.attr

        if func_name and func_name in self.functions:
            if func_name in self._active_call_stack:
                return None
            self._active_call_stack.add(func_name)
            try:
                f_def = self.functions[func_name]
                param_names = [a.arg for a in f_def.args.args]
                tainted_args = []
                for idx, arg in enumerate(node.args):
                    arg_t = self._expr_taint(arg)
                    if arg_t:
                        p_name = param_names[idx] if idx < len(param_names) else f"arg{idx}"
                        tainted_args.append((p_name, arg_t))
                for kw in node.keywords:
                    kw_t = self._expr_taint(kw.value)
                    if kw_t and kw.arg:
                        tainted_args.append((kw.arg, kw_t))

                # 1. If arguments are tainted, check if return uses that parameter
                if tainted_args:
                    ret_nodes = [n for n in ast.walk(f_def) if isinstance(n, ast.Return) and n.value is not None]
                    for p_name, arg_t in tainted_args:
                        for ret in ret_nodes:
                            ret_names = {n.id for n in ast.walk(ret.value) if isinstance(n, ast.Name)}
                            if p_name in ret_names:
                                return f"'{func_name}()' propagating tainted parameter '{p_name}' ({arg_t})"
                    p_name, arg_t = tainted_args[0]
                    return f"'{func_name}()' called with tainted input ({arg_t})"

                # 2. Check if the function return statement itself produces future taint!
                ret_nodes = [n for n in ast.walk(f_def) if isinstance(n, ast.Return) and n.value is not None]
                for ret in ret_nodes:
                    ret_taint = self._expr_taint(ret.value)
                    if ret_taint:
                        return f"'{func_name}()' returns future-tainted data ({ret_taint})"
            finally:
                self._active_call_stack.discard(func_name)
        elif isinstance(node.func, ast.Name):
            # Check if calling an unknown function with tainted arguments
            for arg in node.args:
                arg_taint = self._expr_taint(arg)
                if arg_taint:
                    return f"function receives tainted input: {arg_taint}"
        
        # R2-9 fix: Detect getattr(obj, 'shift')(-1) and similar patterns
        # Pattern: call(getattr(obj, 'shift'), -1) => obj.shift(-1)
        if isinstance(node.func, ast.Call):
            inner_call = node.func
            if isinstance(inner_call.func, ast.Name) and inner_call.func.id == 'getattr':
                if len(inner_call.args) >= 2 and isinstance(inner_call.args[1], ast.Constant):
                    attr_name = inner_call.args[1].value
                    if attr_name == 'shift':
                        for arg in node.args:
                            if self._is_negative_period(arg):
                                return "getattr(..., 'shift')() with negative period (future access)"
                        for kw in node.keywords:
                            if kw.arg == 'periods' and self._is_negative_period(kw.value):
                                return "getattr(..., 'shift')() with negative period (future access)"
                    elif attr_name == 'diff':
                        for arg in node.args:
                            if self._is_negative_period(arg):
                                return "getattr(..., 'diff')() with negative period (future access)"
                        for kw in node.keywords:
                            if kw.arg == 'periods' and self._is_negative_period(kw.value):
                                return "getattr(..., 'diff')() with negative period (future access)"
                    elif attr_name in ('bfill', 'backfill'):
                        return f"getattr(..., '{attr_name}')() backfills from future values"
        
        return None
    
    @staticmethod
    def _is_target_name(name: Optional[str]) -> bool:
        """Recognize conventional target names, including DataFrame column paths."""
        if not name:
            return False
        final_name = name.lower().rsplit('.', 1)[-1]
        exact = {
            'y', 'target', 'targets', 'label', 'labels', 'y_true', 'y_train', 'y_test',
            'next_tok', 'next_token', 'next_word', 'next_char', 'next_close',
            'next_price', 'next_return', 'next_ret', 'future_return', 'forward_return',
            'fwd_ret',
        }
        return final_name in exact or final_name.startswith(('y_', 'target_', 'label_', '&-', '&s-'))

    @classmethod
    def _is_target_expression(cls, node: ast.AST) -> bool:
        """Recognize target variables/columns through simple label transformations."""
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and cls._is_target_name(child.id):
                return True
            if (isinstance(child, ast.Subscript)
                    and isinstance(child.slice, ast.Constant)
                    and isinstance(child.slice.value, str)
                    and cls._is_target_name(child.slice.value)):
                return True
        return False

    def _check_sinks(self, tree: ast.AST):
        """Pass 2: Check if tainted or test-contaminated data flows into sensitive sinks."""
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            
            if isinstance(node.func, ast.Attribute):
                method = node.func.attr
                sinks = {'fit', 'fit_transform', 'fit_predict', 'train',
                         'partial_fit', 'predict', 'score',
                         'cross_validate', 'cross_val_score', 'cross_val_predict',
                         'GridSearchCV', 'RandomizedSearchCV'}
                
                if method in sinks:
                    # Check positional arguments for future taint (F001)
                    # Exemption: In supervised forecasting, target labels are legitimately future-shifted.
                    # Future taint is strictly forbidden in input features X (arg 0), but permitted in target y (arg 1).
                    for idx, arg in enumerate(node.args):
                        # Exemption: In supervised forecasting, the target label (y, label, target) is legitimately future-shifted.
                        if idx == 1 and method in ('fit', 'fit_predict', 'train', 'partial_fit', 'score'):
                            if self._is_target_expression(arg):
                                continue
                        if idx == 2 and method in ('cross_validate', 'cross_val_score', 'cross_val_predict'):
                            if self._is_target_expression(arg):
                                continue
                        arg_taint = self._expr_taint(arg)
                        if arg_taint:
                            self.diagnostics.append(Diagnostic(
                                node.lineno, node.col_offset, "error", "F001",
                                f"Tainted data flows into .{method}(): {arg_taint}",
                                "Ensure training/prediction data is free of future information"))
                    # Check keyword arguments for future taint (F001)
                    for kw in node.keywords:
                        kw_name = kw.arg if kw.arg else "**kwargs"
                        if kw_name in ('y', 'target', 'label', 'labels', 'targets') and method in ('fit', 'fit_predict', 'train', 'partial_fit', 'score', 'cross_validate', 'cross_val_score'):
                            continue
                        kw_taint = self._expr_taint(kw.value)
                        if kw_taint:
                            self.diagnostics.append(Diagnostic(
                                node.lineno, node.col_offset, "error", "F001",
                                f"Tainted data flows into .{method}() via keyword '{kw_name}': {kw_taint}",
                                "Ensure training/prediction data is free of future information"))

                # Check F002: Data contamination & test partitions in training sinks
                training_sinks = {'fit', 'fit_transform', 'fit_predict', 'train', 'partial_fit',
                                  'cross_validate', 'cross_val_score', 'cross_val_predict',
                                  'GridSearchCV', 'RandomizedSearchCV'}
                if method in training_sinks:
                    obj_name = self._get_obj_name(node.func.value)
                    safe_objects = {'fig', 'figure', 'ax', 'axes', 'plt', 'layout',
                                    'canvas', 'widget', 'app', 'db', 'session', 'socket',
                                    'parser', 'formatter', 'logger', 'handler'}
                    if obj_name and obj_name.lower() in safe_objects:
                        continue
                    
                    for arg in node.args:
                        var_name = self._get_var_name(arg)
                        if var_name:
                            base_var = var_name.split('.')[0]
                            if base_var in self.test_contaminated_vars:
                                reason = self.test_contaminated_vars[base_var]
                                self.diagnostics.append(Diagnostic(
                                    node.lineno, node.col_offset, "error", "F002",
                                    f"Data contamination: '{base_var}' contains test partition data ({reason}) but is passed to .{method}()",
                                    "Ensure data passed to .{method}() contains only genuine training data without test partitions"))
                            elif base_var in self.test_vars or (base_var not in self.train_vars and any(m in base_var.lower() for m in self.test_markers)):
                                self.diagnostics.append(Diagnostic(
                                    node.lineno, node.col_offset, "error", "F002",
                                    f"Test data passed to training sink: '{base_var}' is a test/validation partition but is passed to .{method}()",
                                    "Call .{method}() only on training data, use .transform() or .predict() on test data"))
                    
                    validation_monitor_kwargs = {
                        'eval_set', 'sample_weight_eval_set', 'validation_data',
                        'val_data', 'valid_sets',
                    }
                    for kw in node.keywords:
                        kw_name = kw.arg if kw.arg else "**kwargs"
                        if kw_name in validation_monitor_kwargs:
                            continue
                        var_name = self._get_var_name(kw.value)
                        if kw_name in validation_monitor_kwargs:
                            continue
                        if var_name:
                            base_var = var_name.split('.')[0]
                            if base_var in self.test_contaminated_vars:
                                reason = self.test_contaminated_vars[base_var]
                                self.diagnostics.append(Diagnostic(
                                    node.lineno, node.col_offset, "error", "F002",
                                    f"Data contamination: keyword '{kw_name}' receives '{base_var}' which contains test partition data ({reason}) in .{method}()",
                                    "Ensure data passed to .{method}() contains only genuine training data without test partitions"))
                            elif base_var in self.test_vars or (base_var not in self.train_vars and any(m in base_var.lower() for m in self.test_markers)):
                                self.diagnostics.append(Diagnostic(
                                    node.lineno, node.col_offset, "error", "F002",
                                    f"Test data passed to training sink: keyword '{kw_name}' receives test partition '{base_var}' in .{method}()",
                                    "Call .{method}() only on training data, use .transform() or .predict() on test data"))

                # Check serialization sinks (persistent artifact lineage)
                serialization_sinks = {'to_parquet', 'to_csv', 'to_feather', 'to_pickle', 'to_hdf', 'to_sql'}
                if method in serialization_sinks:
                    artifact_name = None
                    if node.args:
                        if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                            artifact_name = node.args[0].value
                        elif isinstance(node.args[0], ast.Name) and node.args[0].id in self.constants:
                            artifact_name = str(self.constants[node.args[0].id])
                    if not artifact_name:
                        for kw in node.keywords:
                            if kw.arg in ('path', 'path_or_buf', 'filepath_or_buffer', 'where'):
                                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                    artifact_name = kw.value.value
                                elif isinstance(kw.value, ast.Name) and kw.value.id in self.constants:
                                    artifact_name = str(self.constants[kw.value.id])
                    
                    artifact_base = os.path.basename(artifact_name) if artifact_name else "<artifact>"

                    # Check future taint serialization
                    obj_taint = self._expr_taint(node.func.value)
                    if not obj_taint and node.args:
                        for a in node.args[1:]:
                            t = self._expr_taint(a)
                            if t:
                                obj_taint = t
                                break
                    if obj_taint:
                        if artifact_name:
                            TaintTracker._artifact_taints[artifact_name] = obj_taint
                            TaintTracker._artifact_taints[artifact_base] = obj_taint
                        self.diagnostics.append(Diagnostic(
                            node.lineno, node.col_offset, "error", "F001",
                            f"Future-tainted data serialized to artifact '{artifact_base}': {obj_taint}",
                            "Do not persist future-tainted features to disk"
                        ))

                    # Check test contamination serialization
                    obj_contam = self._expr_contains_test(node.func.value)
                    if not obj_contam and node.args:
                        for a in node.args[1:]:
                            c = self._expr_contains_test(a)
                            if c:
                                obj_contam = c
                                break
                    if obj_contam:
                        if artifact_name:
                            TaintTracker._artifact_contaminations[artifact_name] = obj_contam
                            TaintTracker._artifact_contaminations[artifact_base] = obj_contam
                        self.diagnostics.append(Diagnostic(
                            node.lineno, node.col_offset, "error", "F002",
                            f"Data contamination: test partition or contaminated data serialized to artifact '{artifact_base}' ({obj_contam})",
                            "Do not serialize test or contaminated data into feature storage"
                        ))

    def _expr_contains_test(self, expr: Optional[ast.AST]) -> Optional[str]:
        """Check if an expression incorporates test partition data or contaminated variables."""
        if expr is None:
            return None
        
        # 1. Direct variable name
        if isinstance(expr, ast.Name):
            var_id = expr.id
            if var_id in self.test_contaminated_vars:
                return f"contaminated variable '{var_id}' ({self.test_contaminated_vars[var_id]})"
            if var_id in self.test_vars:
                return f"test partition '{var_id}'"
            if var_id not in self.train_vars and any(m in var_id.lower() for m in self.test_markers):
                return f"test partition '{var_id}'"
            return None
        
        # 2. Function / Method Calls
        if isinstance(expr, ast.Call):
            call_name = self._get_call_name(expr)
            if call_name in ('read_parquet', 'read_csv', 'read_feather', 'read_pickle', 'read_table', 'read_hdf', 'read_sql', 'load'):
                art_name = None
                if expr.args:
                    if isinstance(expr.args[0], ast.Constant) and isinstance(expr.args[0].value, str):
                        art_name = expr.args[0].value
                    elif isinstance(expr.args[0], ast.Name) and expr.args[0].id in self.constants:
                        art_name = str(self.constants[expr.args[0].id])
                if not art_name:
                    for kw in expr.keywords:
                        if kw.arg in ('path', 'path_or_buf', 'filepath_or_buffer', 'filepath'):
                            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                art_name = kw.value.value
                            elif isinstance(kw.value, ast.Name) and kw.value.id in self.constants:
                                art_name = str(self.constants[kw.value.id])
                if art_name:
                    art_base = os.path.basename(art_name)
                    if art_name in TaintTracker._artifact_contaminations:
                        return f"serialized artifact '{art_base}' carries persisted test contamination ({TaintTracker._artifact_contaminations[art_name]})"
                    if art_base in TaintTracker._artifact_contaminations:
                        return f"serialized artifact '{art_base}' carries persisted test contamination ({TaintTracker._artifact_contaminations[art_base]})"

            # Concatenation & container construction: pd.concat([X_train, X_test]), pd.DataFrame({'a': X_test})
            if call_name in ('concat', 'concatenate', 'vstack', 'hstack', 'DataFrame', 'Series', 'array', 'asarray', 'from_dict'):
                for arg in expr.args:
                    reason = self._expr_contains_test(arg)
                    if reason:
                        return f"{call_name}() including {reason}"
                for kw in expr.keywords:
                    reason = self._expr_contains_test(kw.value)
                    if reason:
                        return f"{call_name}({kw.arg}=...) including {reason}"
            
            # Method calls
            if isinstance(expr.func, ast.Attribute):
                method = expr.func.attr
                obj_reason = self._expr_contains_test(expr.func.value)
                if obj_reason:
                    return f".{method}() on {obj_reason}"
                if method in ('append', 'merge', 'join'):
                    for arg in expr.args:
                        arg_reason = self._expr_contains_test(arg)
                        if arg_reason:
                            return f".{method}() with {arg_reason}"
            
            # Helper functions defined in this module or imported from local modules
            func_name = None
            if isinstance(expr.func, ast.Name):
                func_name = expr.func.id
            elif isinstance(expr.func, ast.Attribute):
                if isinstance(expr.func.value, ast.Name):
                    inst_var = expr.func.value.id
                    if inst_var in self.instance_classes:
                        func_name = f"{self.instance_classes[inst_var]}.{expr.func.attr}"
                    else:
                        func_name = f"{expr.func.value.id}.{expr.func.attr}"
                if not func_name or func_name not in self.functions:
                    common_std_methods = {'mean', 'std', 'sum', 'min', 'max', 'count', 'head', 'tail',
                                          'fit', 'predict', 'transform', 'items', 'keys', 'values',
                                          'to_csv', 'to_numpy', 'values', 'copy', 'dropna', 'fillna'}
                    if expr.func.attr in self.functions and expr.func.attr not in common_std_methods:
                        func_name = expr.func.attr

            if func_name and func_name in self.functions:
                    f_def = self.functions[func_name]
                    param_names = [a.arg for a in f_def.args.args]
                    contaminated_params = []
                    for idx, arg in enumerate(expr.args):
                        reason = self._expr_contains_test(arg)
                        if reason:
                            p_name = param_names[idx] if idx < len(param_names) else f"arg{idx}"
                            contaminated_params.append((p_name, reason))
                    
                    if contaminated_params:
                        # Check return statements in f_def
                        ret_nodes = [n for n in ast.walk(f_def) if isinstance(n, ast.Return) and n.value is not None]
                        for p_name, reason in contaminated_params:
                            for ret in ret_nodes:
                                ret_names = {n.id for n in ast.walk(ret.value) if isinstance(n, ast.Name)}
                                if p_name in ret_names:
                                    return f"helper function '{func_name}()' returning {reason}"
                        p_name, reason = contaminated_params[0]
                        return f"helper function '{func_name}()' receiving {reason}"
        
        # 3. Binary operations: a + b
        if isinstance(expr, ast.BinOp):
            left_r = self._expr_contains_test(expr.left)
            if left_r:
                return left_r
            return self._expr_contains_test(expr.right)
        
        # 4. List / Tuple / Set / Dict: [a, b], {'a': b}
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for elt in expr.elts:
                r = self._expr_contains_test(elt)
                if r:
                    return r
        if isinstance(expr, ast.Dict):
            for val in expr.values:
                r = self._expr_contains_test(val)
                if r:
                    return r
        
        # 5. Subscript: obj[...]
        if isinstance(expr, ast.Subscript):
            val_r = self._expr_contains_test(expr.value)
            if val_r:
                return val_r
            slice_r = self._expr_contains_test(expr.slice)
            if slice_r:
                return f"indexed by {slice_r}"
        
        # 6. Attribute: obj.attr
        if isinstance(expr, ast.Attribute):
            return self._expr_contains_test(expr.value)
        
        return None

    def _get_call_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                return node.func.id
            if isinstance(node.func, ast.Attribute):
                return node.func.attr
        return ""

    def _get_obj_name(self, node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        return None

    def _get_var_name(self, node: ast.AST) -> Optional[str]:
        """Extract variable name from an assignment target or expression."""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Subscript):
            base = self._get_var_name(node.value)
            if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                return f"{base}.{node.slice.value}" if base else node.slice.value
            return base
        if isinstance(node, ast.Attribute):
            base = self._get_var_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return None
