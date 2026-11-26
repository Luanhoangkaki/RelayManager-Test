# -*- coding: utf-8 -*-
"""Update history persistence module.

Stores durable update transaction history in shared_dir.
Survives panel/daemon restarts and VPS reboots.
"""

import json
import logging
import time
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

HISTORY_FILENAME = "update-history.json"
MAX_HISTORY_ENTRIES = 50


def _read_history_file(shared_dir: str) -> list[dict]:
    """Read history file, return list of entries."""
    history_file = Path(shared_dir) / HISTORY_FILENAME
    try:
        if not history_file.exists():
            return []
        content = history_file.read_text(encoding="utf-8")
        data = json.loads(content)
        if isinstance(data, dict) and "entries" in data:
            entries = data["entries"]
            if isinstance(entries, list):
                return entries
        return []
    except Exception as e:
        logger.warning(f"Cannot read history file: {e}")
        return []


def _write_history_file(shared_dir: str, entries: list[dict]):
    """Write history file atomically."""
    history_file = Path(shared_dir) / HISTORY_FILENAME
    try:
        # Keep only latest entries
        limited = entries[-MAX_HISTORY_ENTRIES:] if len(entries) > MAX_HISTORY_ENTRIES else entries

        data = {
            "version": 1,
            "entries": limited,
            "last_updated": int(time.time()),
        }

        # Atomic write
        temp_file = history_file.with_suffix(".tmp")
        temp_file.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        temp_file.replace(history_file)
    except Exception as e:
        logger.error(f"Cannot write history file: {e}")


def add_history_entry(
    shared_dir: str,
    source_version: str,
    target_version: str,
    commit_sha: str,
    started_at: int,
    ended_at: int,
    result: str,
    error_message: str = "",
    rollback_result: str = "",
    final_version: str = "",
    backup_path: str = "",
) -> bool:
    """Add update history entry.

    Args:
        shared_dir: Shared directory path
        source_version: Version before update
        target_version: Target version
        commit_sha: Commit SHA (up to 40 chars)
        started_at: Unix timestamp when update started
        ended_at: Unix timestamp when update ended
        result: Update result (success, failed, rollback_success, rollback_failed)
        error_message: Error message if failed
        rollback_result: Rollback result if applicable
        final_version: Actual version after transaction
        backup_path: Backup directory path

    Returns:
        True if successfully added, False otherwise
    """
    try:
        entries = _read_history_file(shared_dir)

        entry = {
            "source_version": source_version,
            "target_version": target_version,
            "commit_sha": commit_sha[:40],
            "started_at": started_at,
            "ended_at": ended_at,
            "duration": ended_at - started_at if ended_at > started_at else 0,
            "result": result,
            "error_message": error_message,
            "rollback_result": rollback_result,
            "final_version": final_version,
            "backup_path": backup_path,
            "timestamp": int(time.time()),
        }

        entries.append(entry)
        _write_history_file(shared_dir, entries)
        return True
    except Exception as e:
        logger.error(f"Cannot add history entry: {e}")
        return False


def get_history(shared_dir: str, limit: int = 10) -> list[dict]:
    """Get recent update history entries.

    Args:
        shared_dir: Shared directory path
        limit: Maximum number of entries to return

    Returns:
        List of history entries, most recent first
    """
    entries = _read_history_file(shared_dir)
    # Return most recent first
    return list(reversed(entries[-limit:]))


def get_last_update(shared_dir: str) -> Optional[dict]:
    """Get the most recent update entry.

    Returns:
        Last history entry or None
    """
    entries = _read_history_file(shared_dir)
    return entries[-1] if entries else None


def clear_history(shared_dir: str) -> bool:
    """Clear all history entries (for testing only).

    Returns:
        True if successfully cleared
    """
    try:
        _write_history_file(shared_dir, [])
        return True
    except Exception:
        return False
