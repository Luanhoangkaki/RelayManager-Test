# -*- coding: utf-8 -*-
"""Daemon heartbeat validation helpers.

Checks daemon liveness based on heartbeat file timestamp and PID.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

logger = logging.getLogger("relay-updater")

HEARTBEAT_MAX_AGE = 10  # seconds


def read_heartbeat(heartbeat_file: Path | str) -> dict | None:
    """Read heartbeat file and return parsed data.

    Args:
        heartbeat_file: Path to heartbeat JSON file

    Returns:
        Heartbeat data dict, or None if file missing/invalid
    """
    path = Path(heartbeat_file)
    if not path.exists():
        return None

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        logger.debug("Failed to read heartbeat %s: %s", path, exc)
        return None


def is_daemon_alive(
    heartbeat_file: Path | str,
    max_age: int = HEARTBEAT_MAX_AGE,
) -> bool:
    """Check if daemon is alive based on heartbeat timestamp and PID liveness.

    Returns True only if:
    1. Heartbeat file exists and is valid JSON
    2. Contains pid, status, and timestamp fields
    3. Timestamp is not older than max_age seconds
    4. PID exists and is a running process (or we cannot verify on Windows)

    Args:
        heartbeat_file: Path to heartbeat JSON file
        max_age: Maximum age in seconds for timestamp

    Returns:
        True if daemon appears to be alive, False otherwise
    """
    heartbeat = read_heartbeat(heartbeat_file)
    if not heartbeat:
        return False

    # Check required fields
    if not all(k in heartbeat for k in ["pid", "status", "timestamp"]):
        logger.debug("Heartbeat missing required fields")
        return False

    # Check timestamp freshness
    now = int(time.time())
    hb_time = int(heartbeat.get("timestamp", 0))
    if now - hb_time > max_age:
        logger.debug("Heartbeat stale: %ds old (max %ds)", now - hb_time, max_age)
        return False

    # Check PID liveness (best effort)
    pid = int(heartbeat.get("pid", 0))
    if pid <= 0:
        logger.debug("Heartbeat has invalid PID: %s", pid)
        return False

    try:
        if os.name == 'posix':
            # On POSIX, os.kill(pid, 0) checks if process exists without sending signal
            os.kill(pid, 0)
        # On Windows or if check succeeds, assume alive
        return True
    except ProcessLookupError:
        # Process does not exist
        logger.debug("Heartbeat PID %d not found", pid)
        return False
    except (PermissionError, OSError):
        # Process exists but we can't verify - assume alive
        logger.debug("Cannot verify PID %d (permission/OS error) - assuming alive", pid)
        return True
    except NotImplementedError:
        # Platform doesn't support os.kill - assume alive
        logger.debug("Cannot verify PID %d (not implemented) - assuming alive", pid)
        return True
