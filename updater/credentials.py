# -*- coding: utf-8 -*-
"""Read the GitHub token stored by the web panel, for the updater daemon.

The panel encrypts the token with a Fernet key derived from
`config/session-secret` (same derivation as app/main.py). The daemon runs as
the same OS user, so it can decrypt it at update time. Secrets are never
written to the queue file.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

SETTINGS_FILENAME = "update-settings.json"
SESSION_SECRET_FILENAME = "session-secret"


def _read_secret(path: Path) -> str:
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    return value


def token_configured(config_dir) -> bool:
    """True when the panel has a stored (encrypted) token."""
    try:
        data = json.loads(
            (Path(config_dir) / SETTINGS_FILENAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return bool(isinstance(data, dict) and data.get("token_enc"))


def load_token(config_dir) -> str:
    """Decrypt and return the GitHub token, or '' when not configured."""
    cfg = Path(config_dir)
    try:
        settings = json.loads(
            (cfg / SETTINGS_FILENAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    encoded = str((settings or {}).get("token_enc") or "")
    if not encoded:
        return ""
    secret = _read_secret(cfg / SESSION_SECRET_FILENAME)
    if not secret:
        return ""

    from cryptography.fernet import Fernet  # local import: daemon-only path

    key = base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest())
    return Fernet(key).decrypt(encoded.encode()).decode()


def auth_header(config_dir):
    """Return an Authorization header value for GitHub, or None."""
    try:
        token = load_token(config_dir)
    except Exception:
        return None
    token = (token or "").strip()
    return "Bearer " + token if token else None
