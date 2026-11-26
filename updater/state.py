# -*- coding: utf-8 -*-
"""Atomic access to the update panel's state file (config/update-state.json).

The daemon and the Flask panel are different processes; writes are done with
temp file + os.replace so a reader never sees a half-written JSON file.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

STATE_FILENAME = "update-state.json"


def state_path(config_dir) -> Path:
    return Path(config_dir) / STATE_FILENAME


def read_state(config_dir) -> dict:
    path = state_path(config_dir)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_state(config_dir, **fields) -> dict:
    """Merge fields into the state file atomically. Returns the new dict."""
    path = state_path(config_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = read_state(config_dir)
    data.update(fields)
    temp_path = path.with_name("%s.%d.tmp" % (path.name, os.getpid()))
    fd = os.open(temp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
        os.replace(temp_path, path)
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise
    return data
