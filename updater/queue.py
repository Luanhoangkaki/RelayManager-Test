# -*- coding: utf-8 -*-
"""Queue-based update submission for the independent updater daemon.

The web panel writes a small JSON request; the daemon validates it again and
executes it. The queue NEVER contains secrets (no GitHub token, no auth
header, no restart command).

Contract (public GitHub Release or private release asset URL):
  target_version : tag, e.g. "v8.9.10"
  asset_url      : https://github.com/... or https://api.github.com/...
  checksum       : SHA-256 hex of the tarball (required)
  commit_sha     : commit SHA for the release (required for version transition)
  mode           : "release" only (main-branch commits are never applied)
  timestamp      : unix seconds, request older than 5 minutes is rejected
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
from pathlib import Path

from updater.version import parse_version
from updater.version_transition import check_version_transition

QUEUE_FILENAME = "update-queue.json"
MAX_REQUEST_AGE_SECONDS = 300

_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+){1,3}$")
_CHECKSUM_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ALLOWED_HOSTS = {"github.com", "api.github.com"}


def submit_update_request(
    target_version: str,
    asset_url: str = "",
    checksum: str = "",
    commit_sha: str = "",
    shared_dir: str = "",
    mode: str = "release",
    asset_name: str = "",
    download_url: str = "",
    **_ignored,
) -> dict:
    """Submit an update request to the queue file.

    Returns immediately without blocking Gunicorn. ``download_url`` is a
    backwards-compatible alias for ``asset_url``; any other kwargs (legacy
    auth_header/restart_command) are deliberately ignored and never stored.
    """
    asset_url = (asset_url or download_url or "").strip()
    request_data = {
        "target_version": str(target_version or "").strip(),
        "asset_url": asset_url,
        "asset_name": str(asset_name or "").strip()[:200],
        "checksum": str(checksum or "").strip().lower(),
        "commit_sha": str(commit_sha or "").strip()[:40],
        "mode": "release",
        "timestamp": int(time.time()),
    }

    try:
        shared_path = Path(shared_dir)
        if not shared_path.is_dir():
            return {
                "ok": False,
                "message": "Thư mục chia sẻ không tồn tại: %s" % shared_dir,
            }

        queue_file = shared_path / QUEUE_FILENAME
        temp_file = queue_file.with_name(
            "%s.%d.tmp" % (queue_file.name, os.getpid()))
        fd = os.open(temp_file, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(request_data, handle, indent=2, ensure_ascii=False)
        os.replace(temp_file, queue_file)
        try:
            os.chmod(queue_file, 0o600)
        except OSError:
            pass

        return {
            "ok": True,
            "message": "Yêu cầu cập nhật %s đã được gửi đến updater daemon"
                       % request_data["target_version"],
        }
    except Exception as exc:
        return {
            "ok": False,
            "message": "Không thể gửi yêu cầu cập nhật: %s" % exc,
        }


def queue_file_age(shared_dir: str):
    """Age in seconds of the pending queue file, or None when absent."""
    path = Path(shared_dir) / QUEUE_FILENAME
    try:
        return max(0.0, time.time() - path.stat().st_mtime)
    except OSError:
        return None


def validate_queue_request(data: dict, current_version: str, shared_dir: str = "") -> tuple[bool, str]:
    """Validate a queued update request (defense in depth in the daemon).

    Checks: required fields, release-only mode, age/replay, checksum format,
    GitHub HTTPS URL allow-list, version format, downgrade protection, and
    version transition authorization.
    """
    if not isinstance(data, dict):
        return False, "Invalid queue request"

    required = ["target_version", "asset_url", "checksum", "timestamp", "mode"]
    if not all(key in data for key in required):
        return False, "Missing required fields in queue request"

    target_version = str(data.get("target_version") or "").strip()
    asset_url = str(data.get("asset_url") or "").strip()
    checksum = str(data.get("checksum") or "").strip()
    commit_sha = str(data.get("commit_sha") or "").strip()[:40]
    mode = str(data.get("mode") or "")

    try:
        age_seconds = time.time() - int(data.get("timestamp"))
    except (TypeError, ValueError):
        return False, "Invalid timestamp format"
    if age_seconds < -60:
        return False, "Request timestamp is in the future (clock skew?)"
    if age_seconds > MAX_REQUEST_AGE_SECONDS:
        return False, "Request expired (%ds old, max %ds)" % (
            int(age_seconds), MAX_REQUEST_AGE_SECONDS)

    if mode != "release":
        return False, "Only approved GitHub Releases can be applied (mode=%s)" % mode

    if not _VERSION_RE.match(target_version):
        return False, "Invalid version format: %s" % target_version

    if not _CHECKSUM_RE.match(checksum):
        return False, "Missing or invalid SHA-256 checksum"

    try:
        parts = urllib.parse.urlsplit(asset_url)
    except ValueError:
        return False, "Invalid asset URL"
    if parts.scheme != "https":
        return False, "Asset URL must use HTTPS"
    if parts.hostname not in _ALLOWED_HOSTS:
        return False, ("Asset URL host not allowed: %s (only GitHub release "
                       "hosts are accepted)" % parts.hostname)
    if not parts.path or ".." in asset_url:
        return False, "Suspicious asset URL"

    target_parsed = parse_version(target_version)
    current_parsed = parse_version(current_version)
    if not target_parsed or not current_parsed:
        return False, "Cannot parse version (target=%s current=%s)" % (
            target_version, current_version)

    # Cross-scheme guard. The v8.9.9.65 -> v1.0.2 exception is disabled
    # (TRANSITION_ENABLED=False); this only rejects cross-scheme targets with a
    # clear reason. It never bypasses the downgrade check below.
    if shared_dir:
        transition_result = check_version_transition(
            current_version, target_version, shared_dir, checksum, commit_sha
        )
        if not transition_result.allowed:
            return False, transition_result.reason

    # Downgrade protection always applies (numeric, e.g. .69 < .70, .99 < .100)
    size = max(len(target_parsed), len(current_parsed))
    left = target_parsed + (0,) * (size - len(target_parsed))
    right = current_parsed + (0,) * (size - len(current_parsed))
    if left <= right:
        return False, "Downgrade not allowed: %s <= %s" % (
            target_version, current_version)

    return True, ""
