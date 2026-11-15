"""
PyCheck Configuration Loader
Supports pyproject.toml ([tool.pycheck]) and .pycheck.toml.
"""

import os
import re
from dataclasses import dataclass, field
from typing import Optional, Set, List

try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None


@dataclass
class PyCheckConfig:
    ignore: Set[str] = field(default_factory=set)
    select: Optional[Set[str]] = None
    exclude: List[str] = field(default_factory=list)
    show_info: bool = False
    quiet: bool = False


def _parse_simple_toml_section(content: str, section_name: str) -> dict:
    """Lightweight pure-Python fallback parser for basic TOML sections."""
    lines = content.splitlines()
    in_section = False
    data = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('[') and line.endswith(']'):
            sec = line[1:-1].strip()
            in_section = (sec == section_name)
            continue
        if in_section and '=' in line:
            k, v = line.split('=', 1)
            k = k.strip()
            v = v.strip()
            if v.lower() == 'true':
                data[k] = True
            elif v.lower() == 'false':
                data[k] = False
            elif v.startswith('[') and v.endswith(']'):
                items = re.findall(r'["\']([^"\']+)["\']', v)
                data[k] = items
            elif (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
                data[k] = v[1:-1]
    return data


def _load_from_file(filepath: str, is_pyproject: bool) -> Optional[PyCheckConfig]:
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
    except Exception:
        return None

    raw_cfg = {}
    if tomllib is not None:
        try:
            parsed = tomllib.loads(content)
            if is_pyproject:
                raw_cfg = parsed.get("tool", {}).get("pycheck", {})
            else:
                raw_cfg = parsed.get("pycheck", parsed)
        except Exception:
            raw_cfg = {}
    else:
        section = "tool.pycheck" if is_pyproject else "pycheck"
        raw_cfg = _parse_simple_toml_section(content, section)

    if not raw_cfg and is_pyproject:
        return None

    ignore_list = raw_cfg.get("ignore", [])
    select_list = raw_cfg.get("select", None)
    exclude_list = raw_cfg.get("exclude", [])

    return PyCheckConfig(
        ignore={c.strip().upper() for c in ignore_list},
        select={c.strip().upper() for c in select_list} if select_list is not None else None,
        exclude=list(exclude_list),
        show_info=bool(raw_cfg.get("info", False)),
        quiet=bool(raw_cfg.get("quiet", False))
    )


def load_config(start_path: Optional[str] = None, explicit_config_path: Optional[str] = None) -> PyCheckConfig:
    """Find and load configuration from explicit path, .pycheck.toml, or pyproject.toml."""
    if explicit_config_path:
        if os.path.isfile(explicit_config_path):
            is_pyproject = explicit_config_path.endswith('pyproject.toml')
            cfg = _load_from_file(explicit_config_path, is_pyproject=is_pyproject)
            if cfg is not None:
                return cfg
        return PyCheckConfig()

    if start_path is None:
        start_dir = os.getcwd()
    elif os.path.isfile(start_path):
        start_dir = os.path.dirname(os.path.abspath(start_path))
    else:
        start_dir = os.path.abspath(start_path)

    search_dirs = [start_dir]
    parent = os.path.dirname(start_dir)
    if parent and parent != start_dir:
        search_dirs.append(parent)

    for d in search_dirs:
        # 1. .pycheck.toml
        pycheck_toml = os.path.join(d, ".pycheck.toml")
        if os.path.isfile(pycheck_toml):
            cfg = _load_from_file(pycheck_toml, is_pyproject=False)
            if cfg is not None:
                return cfg

        # 2. pyproject.toml
        pyproject_toml = os.path.join(d, "pyproject.toml")
        if os.path.isfile(pyproject_toml):
            cfg = _load_from_file(pyproject_toml, is_pyproject=True)
            if cfg is not None:
                return cfg

    return PyCheckConfig()
