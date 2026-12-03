"""Legacy license prototype retained for compatibility and unit-level experiments.

This HMAC prototype embeds its key in the package and is not secure for paid
entitlement checks. The CLI and GitHub Action do not use it. Do not issue or
accept these keys for commercial access; production licensing needs a proper
signature scheme with a private issuer key kept outside this package.
"""

import os
import sys
import hmac
import hashlib
import json
from datetime import datetime, timezone
from typing import Dict, Any, Optional, Tuple

# Development-only HMAC secret. It is public because it ships in this source.
_MASTER_VERIFY_KEY = b"NEURON_PYCHECK_ENTERPRISE_CAUSAL_INTEGRITY_2026_SOVEREIGN"
_LICENSE_FILE_PATH = os.path.expanduser("~/.pycheck/license.key")


def generate_license_key(
    firm_name: str,
    tier: str = "ENTERPRISE",
    expiry_date: str = "2027-12-31",
    secret_key: bytes = _MASTER_VERIFY_KEY
) -> str:
    """Generate a development/test key; this format is not suitable for licensing."""
    payload = f"{firm_name.strip()}:{tier.strip().upper()}:{expiry_date.strip()}"
    signature = hmac.new(secret_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24].upper()
    sanitized_firm = "".join(c for c in firm_name.upper() if c.isalnum())[:12]
    return f"PYCHECK-{tier[:3].upper()}-{sanitized_firm}-{expiry_date.replace('-', '')}-{signature}"


def verify_license_key(
    license_key: str,
    firm_name: Optional[str] = None,
    secret_key: bytes = _MASTER_VERIFY_KEY
) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Validate the legacy development/test key format.
    Returns: (is_valid, message, metadata)
    """
    if not license_key or not license_key.strip():
        return False, "No license key provided", {}

    key = license_key.strip()
    parts = key.split("-")
    if len(parts) != 5 or parts[0] != "PYCHECK":
        return False, "Invalid license key format", {}

    tier_code, firm_code, expiry_str, signature = parts[1], parts[2], parts[3], parts[4]

    # Parse expiration
    try:
        expiry_date = datetime.strptime(expiry_str, "%Y%m%d").date()
    except ValueError:
        return False, "Corrupted expiration date in license", {}

    # Check expiration against UTC today
    today = datetime.now(timezone.utc).date()
    if today > expiry_date:
        return False, f"License expired on {expiry_date.isoformat()}", {"expiry": expiry_date.isoformat(), "expired": True}

    # If firm_name provided, verify exact match; otherwise attempt validation
    if firm_name:
        expected_sig = hmac.new(
            secret_key,
            f"{firm_name.strip()}:{('ENTERPRISE' if tier_code == 'ENT' else 'TEAM')}:{expiry_date.strftime('%Y-%m-%d')}".encode("utf-8"),
            hashlib.sha256
        ).hexdigest()[:24].upper()
        if not hmac.compare_digest(signature, expected_sig):
            return False, "Cryptographic signature verification failed for specified firm", {}
    
    tier_name = "Institutional Enterprise" if tier_code == "ENT" else "Quant Team Pro"
    metadata = {
        "valid": True,
        "tier": tier_name,
        "tier_code": tier_code,
        "firm_code": firm_code,
        "expiry": expiry_date.isoformat(),
        "signature": signature
    }
    return True, f"Valid {tier_name} license (Expires: {expiry_date.isoformat()})", metadata


def get_active_license(firm_name: Optional[str] = None) -> Tuple[bool, str, Dict[str, Any]]:
    """Retrieve and validate the active license from environment variable or local license file."""
    # 1. Check environment variable
    env_key = os.environ.get("PYCHECK_LICENSE_KEY")
    if env_key:
        valid, msg, meta = verify_license_key(env_key, firm_name)
        if valid:
            return valid, msg, meta

    # 2. Check local license file (~/.pycheck/license.key)
    if os.path.isfile(_LICENSE_FILE_PATH):
        try:
            with open(_LICENSE_FILE_PATH, "r", encoding="utf-8") as f:
                content = f.read().strip()
                valid, msg, meta = verify_license_key(content, firm_name)
                if valid:
                    return valid, msg, meta
        except Exception:
            pass

    return False, "Community Edition (Unlicensed)", {"tier": "Community", "valid": False}


def save_license_file(license_key: str) -> bool:
    """Save the license key to the user's ~/.pycheck directory."""
    try:
        os.makedirs(os.path.dirname(_LICENSE_FILE_PATH), exist_ok=True)
        with open(_LICENSE_FILE_PATH, "w", encoding="utf-8") as f:
            f.write(license_key.strip())
        return True
    except Exception as e:
        return False
