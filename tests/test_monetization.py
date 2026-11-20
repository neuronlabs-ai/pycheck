import os
import tempfile
import pytest
from datetime import datetime, timedelta, timezone

from pycheck.license import (
    generate_license_key,
    verify_license_key,
    get_active_license,
    save_license_file,
    _MASTER_VERIFY_KEY
)
from pycheck.report_generator import generate_html_audit_report
from pycheck.audit import generate_proof_of_causality_certificate


def test_license_key_generation_and_verification():
    firm = "Two Sigma Investments"
    key = generate_license_key(firm, tier="ENTERPRISE", expiry_date="2028-12-31")
    assert key.startswith("PYCHECK-ENT-TWOSIGMAINVE-20281231-")
    
    valid, msg, meta = verify_license_key(key, firm_name=firm)
    assert valid is True
    assert meta["tier"] == "Institutional Enterprise"
    assert meta["expiry"] == "2028-12-31"


def test_license_key_tamper_detection():
    firm = "Millennium Management"
    key = generate_license_key(firm, tier="ENTERPRISE", expiry_date="2028-12-31")
    
    # Tamper with the signature
    tampered = key[:-4] + "DEAD"
    valid, msg, meta = verify_license_key(tampered, firm_name=firm)
    assert valid is False
    assert "Cryptographic signature verification failed" in msg


def test_license_key_expiration():
    firm = "AQR Capital"
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    expired_key = generate_license_key(firm, tier="TEAM", expiry_date=yesterday)
    
    valid, msg, meta = verify_license_key(expired_key)
    assert valid is False
    assert "expired" in msg.lower()


def test_html_audit_report_generation():
    cert = generate_proof_of_causality_certificate(
        target_path="dummy_path.py",
        total_files=1,
        total_errors=0,
        total_warnings=0,
        diagnostics_by_file={},
        scanned_file_paths=["dummy_path.py"],
        syntax_errors=[]
    )
    html = generate_html_audit_report(cert, firm_name="Citadel Securities")
    
    assert "<!DOCTYPE html>" in html
    assert "PROOF-OF-CAUSALITY™ AUDIT CERTIFICATE" in html
    assert "Citadel Securities" in html
    assert "VERIFIED PASS" in html
    assert cert["sha256_digital_seal"] in html
    assert "Lead Quantitative Portfolio Manager" in html
    assert "Chief Risk Officer" in html
