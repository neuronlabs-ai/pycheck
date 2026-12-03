"""Unit tests for PyCheck's static-analysis report generator."""

import os
import json
from pycheck.audit import generate_static_analysis_report, format_static_analysis_report


def test_audit_report_discloses_warning_findings():
    report = generate_static_analysis_report(
        target_path=".",
        total_files=5,
        total_errors=0,
        total_warnings=2,
        diagnostics_by_file={}
    )
    assert report["audit_status"] == "WARNING_FINDINGS_DETECTED"
    assert report["category_findings"]["temporal"]["error_count"] == 0
    assert report["report_id"].startswith("PYCHECK-REPORT-")
    assert len(report["sha256_report_digest"]) == 64
    
    text = format_static_analysis_report(report)
    assert "[WARNINGS DETECTED: 2]" in text
    assert report["report_id"] in text


def test_audit_certificate_leaks_detected():
    fake_diags = {
        "strategy.py": [
            {"code": "T001", "severity": "error", "message": "Future shift leak"},
            {"code": "F001", "severity": "error", "message": "Cross-fold leakage"}
        ]
    }
    report = generate_static_analysis_report(
        target_path="strategy.py",
        total_files=1,
        total_errors=2,
        total_warnings=0,
        diagnostics_by_file=fake_diags
    )
    assert report["audit_status"] == "ERROR_FINDINGS_DETECTED"
    assert report["category_findings"]["temporal"]["error_count"] == 1
    assert report["category_findings"]["data_flow"]["error_count"] == 1
    assert report["breakdown"]["temporal_errors"] == 1
    assert report["breakdown"]["partition_leak_errors"] == 1
    
    text = format_static_analysis_report(report)
    assert "[ERROR FINDINGS DETECTED]" in text


def test_find_unscanned_local_imports(tmp_path):
    from pycheck.audit import find_unscanned_local_imports

    pkg_dir = tmp_path / "my_project"
    pkg_dir.mkdir()
    
    feat_py = pkg_dir / "features.py"
    feat_py.write_text("def make_feat(): return 1\n", encoding="utf-8")
    
    sub_dir = pkg_dir / "models"
    sub_dir.mkdir()
    backtest_py = sub_dir / "backtest.py"
    backtest_py.write_text("def run(): return 2\n", encoding="utf-8")
    
    train_py = pkg_dir / "train.py"
    train_py.write_text("""
import pandas as pd
import numpy as np
import features
from models import backtest

x = features.make_feat()
y = backtest.run()
""", encoding="utf-8")

    # When only train.py is scanned
    unscanned = find_unscanned_local_imports([str(train_py)], str(pkg_dir))
    assert "features.py" in unscanned
    assert "models/backtest.py" in unscanned or "models" in unscanned

    # When all are scanned
    unscanned_all = find_unscanned_local_imports([str(train_py), str(feat_py), str(backtest_py)], str(pkg_dir))
    assert unscanned_all == []


def test_find_unscanned_relative_imports(tmp_path):
    from pycheck.audit import find_unscanned_local_imports

    pkg_dir = tmp_path / "quant_lib"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    
    util_py = pkg_dir / "utils.py"
    util_py.write_text("def helper(): pass\n", encoding="utf-8")
    
    sub = pkg_dir / "strategies"
    sub.mkdir()
    (sub / "__init__.py").write_text("", encoding="utf-8")
    strat_py = sub / "alpha.py"
    strat_py.write_text("""
from ..utils import helper
from . import alpha
""", encoding="utf-8")

    # Scanning only alpha.py
    unscanned = find_unscanned_local_imports([str(strat_py)], str(pkg_dir))
    assert any("utils.py" in u for u in unscanned)

    # Scanning everything
    all_files = [str(pkg_dir / "__init__.py"), str(util_py), str(sub / "__init__.py"), str(strat_py)]
    unscanned_all = find_unscanned_local_imports(all_files, str(pkg_dir))
    assert unscanned_all == []

