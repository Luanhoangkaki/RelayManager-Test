# -*- coding: utf-8 -*-
"""Version helpers shared by the update panel, queue and deployer.

Kept dependency-free (stdlib only) so the daemon can import it without Flask.
"""

from __future__ import annotations

import re

_VERSION_NUM_RE = re.compile(r"(\d+(?:\.\d+)*)")


def parse_version(text) -> tuple[int, ...]:
    """Return a numeric tuple from a tag like 'v8.9.10' -> (8, 9, 10)."""
    match = _VERSION_NUM_RE.search(str(text or ""))
    if not match:
        return ()
    try:
        return tuple(int(part) for part in match.group(1).split("."))
    except ValueError:
        return ()


def _padded(version: tuple[int, ...], size: int) -> tuple[int, ...]:
    return version + (0,) * (size - len(version))


def is_newer(latest, current) -> bool:
    """True only when both versions parse and latest > current."""
    latest_tuple = parse_version(latest)
    current_tuple = parse_version(current)
    if not latest_tuple or not current_tuple:
        return False
    size = max(len(latest_tuple), len(current_tuple))
    return _padded(latest_tuple, size) > _padded(current_tuple, size)


def same_version(left, right) -> bool:
    """True when both parse and compare numerically equal (v8.9.10 == 8.9.10)."""
    left_tuple = parse_version(left)
    right_tuple = parse_version(right)
    if not left_tuple or not right_tuple:
        return False
    size = max(len(left_tuple), len(right_tuple))
    return _padded(left_tuple, size) == _padded(right_tuple, size)
