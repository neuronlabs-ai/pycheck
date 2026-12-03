"""
Unit tests for PyCheck configuration file support (.pycheck.toml and pyproject.toml)
and CLI --ignore, --select, --config options.
"""

import json
import subprocess
import pytest
from pycheck.config import load_config, PyCheckConfig
from pycheck.analyzer import analyze_code


def test_load_config_from_pyproject_toml(tmp_path):
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text("""
[tool.pycheck]
ignore = ["C001", "U002"]
exclude = ["legacy/", "tests/"]
info = true
quiet = false
""")
    cfg = load_config(str(tmp_path))
    assert cfg.ignore == {"C001", "U002"}
    assert cfg.exclude == ["legacy/", "tests/"]
    assert cfg.show_info is True
    assert cfg.quiet is False


def test_load_config_from_pycheck_toml(tmp_path):
    cfg_file = tmp_path / ".pycheck.toml"
    cfg_file.write_text("""
[pycheck]
ignore = ["T001"]
select = ["T001", "T002"]
quiet = true
""")
    cfg = load_config(str(tmp_path))
    assert cfg.ignore == {"T001"}
    assert cfg.select == {"T001", "T002"}
    assert cfg.quiet is True


def test_analyze_code_with_ignore_and_select():
    code = """
import pandas as pd
df['future_feature'] = df['close'].shift(-1)
corr = df['close'].corr()
"""
    # Without filter: both T001 and C001
    diags, _ = analyze_code(code)
    codes = {d['code'] for d in diags}
    assert 'T001' in codes
    assert 'C001' in codes

    # With ignore T001
    diags_ignored, _ = analyze_code(code, ignore={"T001"})
    codes_ignored = {d['code'] for d in diags_ignored}
    assert 'T001' not in codes_ignored
    assert 'C001' in codes_ignored

    # With select only T001
    diags_selected, _ = analyze_code(code, select={"T001"})
    codes_selected = {d['code'] for d in diags_selected}
    assert 'T001' in codes_selected
    assert 'C001' not in codes_selected


def test_cli_ignore_flag(tmp_path):
    f = tmp_path / "test_leak.py"
    f.write_text("import pandas as pd\ndf['feat'] = df['close'].shift(-1)\n")

    # Run without ignore -> exits 1
    r1 = subprocess.run(["pycheck", str(f), "--json"], capture_output=True, text=True)
    assert r1.returncode == 1
    assert "T001" in r1.stdout

    # Run with --ignore T001 -> exits 0
    r2 = subprocess.run(["pycheck", str(f), "--ignore", "T001", "--json"], capture_output=True, text=True)
    assert r2.returncode == 0
    data = json.loads(r2.stdout)
    assert len(data) == 0


def test_cli_exclude_config(tmp_path):
    subdir = tmp_path / "legacy"
    subdir.mkdir()
    f = subdir / "old_model.py"
    f.write_text("df['feat'] = df['close'].shift(-1)\n")

    pyproj = tmp_path / "pyproject.toml"
    pyproj.write_text("""
[tool.pycheck]
exclude = ["legacy"]
""")
    r = subprocess.run(["pycheck", str(tmp_path), "--config", str(pyproj), "--json"], capture_output=True, text=True)
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert len(data) == 0
