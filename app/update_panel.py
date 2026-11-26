# -*- coding: utf-8 -*-
"""Update Panel — GitHub Private update checker and manual updater.

Standalone module. It never imports app.main; app/main.py registers it with
init_update_panel(app, cipher=TOKEN_CIPHER, app_dir=APP_DIR, config_dir=CONFIG_DIR).

Storage (inside the panel config dir):
  - update-settings.json : GitHub repo settings (token encrypted with the panel Fernet key)
  - update-state.json    : last check result / apply status

Nothing here touches DNS, Cloudflare, VPS, workers or the database.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import login_required

try:
    import requests
except ImportError:
    requests = None

# Import updater modules
from updater.github_api import (
    get_latest_stable_release,
    get_commit_comparison,
    get_release_by_tag,
    is_stable_version_tag,
    GitHubAPIError,
    GitHubRateLimitError,
)
from updater.heartbeat import is_daemon_alive
from updater.queue import submit_update_request, queue_file_age
from updater.history import get_history, get_last_update
from updater.releases import ReleaseFormatError, parse_checksum_text, select_release_assets

GITHUB_API = "https://api.github.com"
USER_AGENT = "relay-manager-update-panel"
SETTINGS_FILENAME = "update-settings.json"
STATE_FILENAME = "update-state.json"
FALLBACK_VERSION = "v8.9.9.65"
MAX_NOTES = 2000
STALE_APPLY_MINUTES = 15
MAX_TARBALL_SIZE = 100 * 1024 * 1024  # 100MB limit
PROTECTED_DIRS = ["config", "data", "logs", "backups", "venv"]  # Never delete these
APPLY_LOCK_FILE = "update-apply.lock"  # Inter-process lock for apply_update
HEALTH_CHECK_TIMEOUT = 30  # seconds
HEALTH_CHECK_INTERVAL = 2  # seconds between checks

# Shared runtime directory for daemon communication (queue, heartbeat,
# history, daemon state). Must match --shared-dir / ReadWritePaths in
# scripts/relay-updater.service.
DEFAULT_SHARED_DIR = "/opt/relay-manager-shared"
HEARTBEAT_FILENAME = "updater-heartbeat.json"  # must match updater/daemon.py

_bp = Blueprint("update_panel", __name__)

_config = {
    "app_dir": "/opt/relay-manager",
    "config_dir": "/opt/relay-manager/config",
    "shared_dir": DEFAULT_SHARED_DIR,  # Shared runtime directory for daemon communication
    "cipher": None,
    # Optional hooks, injected from app/main.py at registration time. They let
    # the module record events without importing the main application.
    "notifier": None,        # callable(title, message, level)
    "activity_logger": None, # callable(event_type, message, level)
}
_state_lock = threading.RLock()
_apply_lock = threading.Lock()  # Thread-level lock (legacy, kept for compatibility)
_bg_started = False


def _notify(title, message, level="info"):
    handler = _config.get("notifier")
    if not handler:
        return
    try:
        handler(title, message, level)
    except Exception:
        pass


def _log_activity(event_type, message, level="INFO"):
    handler = _config.get("activity_logger")
    if not handler:
        return
    try:
        handler(event_type, message, level)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

class UpdateError(Exception):
    """Expected update-check failure (bad config, GitHub error, network...)."""

    def __init__(self, message, status=0):
        super().__init__(message)
        self.message = message
        self.status = status


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value):
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _as_bool(value):
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "on", "yes")


def _clamp_int(value, default, low, high):
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_json(path, data, sensitive=False):
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2, sort_keys=True)
    try:
        os.chmod(tmp, 0o600 if sensitive else 0o644)
    except OSError:
        pass
    os.replace(tmp, path)


def _cfg_dir(config_dir=None):
    return config_dir or _config["config_dir"]


def settings_path(config_dir=None):
    return os.path.join(_cfg_dir(config_dir), SETTINGS_FILENAME)


def state_path(config_dir=None):
    return os.path.join(_cfg_dir(config_dir), STATE_FILENAME)


def _acquire_apply_lock(config_dir):
    """Acquire inter-process lock for update application.
    Returns lock file descriptor on success, raises UpdateError if locked."""
    lock_path = os.path.join(_cfg_dir(config_dir), APPLY_LOCK_FILE)

    try:
        # Open with O_CREAT | O_EXCL for atomic lock acquisition
        fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        # Write PID for debugging
        os.write(fd, f"{os.getpid()}\n".encode())
        return fd
    except FileExistsError:
        # Lock file exists - check if process is still alive
        try:
            with open(lock_path, 'r') as f:
                pid_str = f.read().strip()
            # On Unix, check if process exists
            if pid_str.isdigit():
                try:
                    os.kill(int(pid_str), 0)  # Signal 0 just checks existence
                    raise UpdateError("Đang có tiến trình cập nhật khác chạy", 0)
                except (OSError, ProcessLookupError):
                    # Process dead - remove stale lock
                    os.unlink(lock_path)
                    return _acquire_apply_lock(config_dir)  # Retry
        except Exception:
            pass
        raise UpdateError("Đang có tiến trình cập nhật khác chạy", 0)
    except (AttributeError, ImportError):
        # Windows or no fcntl - fall back to file existence check
        try:
            fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, f"{os.getpid()}\n".encode())
            return fd
        except FileExistsError:
            raise UpdateError("Đang có tiến trình cập nhật khác chạy", 0)


def _release_apply_lock(fd, config_dir):
    """Release inter-process lock."""
    if fd is not None:
        try:
            os.close(fd)
        except Exception:
            pass
    lock_path = os.path.join(_cfg_dir(config_dir), APPLY_LOCK_FILE)
    try:
        os.unlink(lock_path)
    except Exception:
        pass


def _check_health(timeout=HEALTH_CHECK_TIMEOUT, interval=HEALTH_CHECK_INTERVAL):
    """Check if service is healthy by polling /health endpoint.
    Returns True if healthy within timeout, False otherwise."""
    import urllib.request
    import urllib.error

    health_url = "http://127.0.0.1:8088/health"
    deadline = time.time() + timeout

    while time.time() < deadline:
        try:
            req = urllib.request.Request(health_url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=5) as response:
                if response.status == 200:
                    return True
        except (urllib.error.URLError, urllib.error.HTTPError, OSError):
            pass

        # Wait before retry
        remaining = deadline - time.time()
        if remaining > 0:
            time.sleep(min(interval, remaining))

    return False


# ---------------------------------------------------------------------------
# Version comparison
# ---------------------------------------------------------------------------

_VERSION_NUM_RE = re.compile(r"^v?(\d+(?:\.\d+)*)$", re.IGNORECASE)


def parse_version(text):
    """Return a numeric tuple from a tag like 'v8.9.10' -> (8, 9, 10)."""
    match = _VERSION_NUM_RE.search(str(text or ""))
    if not match:
        return ()
    try:
        return tuple(int(part) for part in match.group(1).split("."))
    except ValueError:
        return ()


def is_newer(latest, current):
    """True only when both versions parse and latest > current."""
    latest_tuple = parse_version(latest)
    current_tuple = parse_version(current)
    if not latest_tuple or not current_tuple:
        return False
    size = max(len(latest_tuple), len(current_tuple))
    left = latest_tuple + (0,) * (size - len(latest_tuple))
    right = current_tuple + (0,) * (size - len(current_tuple))
    return left > right


def read_version(app_dir=None):
    """Read the VERSION file at the project root (single source of truth).
    Production may not have VERSION file - return fallback if missing."""
    app_dir = app_dir or _config["app_dir"]
    version_file = os.path.join(app_dir, "VERSION")
    if not os.path.isfile(version_file):
        # Production VPS may not have VERSION file
        return FALLBACK_VERSION
    try:
        with open(version_file, "r", encoding="utf-8") as handle:
            value = handle.read().strip()
        return value or FALLBACK_VERSION
    except Exception:
        return FALLBACK_VERSION


def local_git_commit(app_dir=None):
    """Return current git HEAD of the panel checkout, or '' when unavailable."""
    app_dir = app_dir or _config["app_dir"]
    try:
        proc = subprocess.run(
            ["git", "-C", app_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=8,
        )
        if proc.returncode == 0:
            return (proc.stdout or "").strip()
    except Exception:
        pass
    return ""


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def default_settings():
    return {
        "enabled": True,
        "repo_owner": "Luanhoangkaki",
        "repo_name": "RelayManager",
        "branch": "main",
        "mode": "release",            # release: latest release/tag, branch: HEAD commit
        "token_enc": "",
        "check_interval_minutes": 60,
        "apply_enabled": False,
        "apply_restart": True,
        "restart_command": "systemctl restart relay-manager",
    }


def _normalize_settings(raw):
    data = default_settings()
    if isinstance(raw, dict):
        for key in data:
            if key in raw:
                data[key] = raw[key]
    data["enabled"] = _as_bool(data.get("enabled"))
    data["apply_enabled"] = _as_bool(data.get("apply_enabled"))
    data["apply_restart"] = _as_bool(data.get("apply_restart"))
    data["repo_owner"] = str(data.get("repo_owner") or "").strip()[:100]
    data["repo_name"] = str(data.get("repo_name") or "").strip()[:100]
    data["branch"] = str(data.get("branch") or "").strip()[:200] or "main"
    data["mode"] = "branch" if str(data.get("mode") or "") == "branch" else "release"
    data["token_enc"] = str(data.get("token_enc") or "")
    data["check_interval_minutes"] = _clamp_int(
        data.get("check_interval_minutes"), 60, 5, 1440)
    data["restart_command"] = str(data.get("restart_command") or "").strip()[:300]
    return data


def load_settings(config_dir=None):
    return _normalize_settings(_read_json(settings_path(config_dir)))


def save_settings(form, token_plain="", cipher=None, clear_token=False,
                  config_dir=None):
    """Persist settings from a form-like mapping. Returns normalized settings."""
    get = form.get if hasattr(form, "get") else (lambda key, default=None: None)
    current = load_settings(config_dir)
    data = dict(current)
    data["enabled"] = _as_bool(get("enabled"))
    data["apply_enabled"] = _as_bool(get("apply_enabled"))
    data["apply_restart"] = _as_bool(get("apply_restart"))
    data["repo_owner"] = str(get("repo_owner", "") or "").strip()[:100]
    data["repo_name"] = str(get("repo_name", "") or "").strip()[:100]
    data["branch"] = str(get("branch", "") or "").strip()[:200] or "main"
    data["mode"] = "branch" if str(get("mode", "") or "") == "branch" else "release"
    data["check_interval_minutes"] = _clamp_int(
        get("check_interval_minutes"), current["check_interval_minutes"], 5, 1440)
    data["restart_command"] = str(get("restart_command", "") or "").strip()[:300]

    token_plain = (token_plain or "").strip()
    if clear_token:
        data["token_enc"] = ""
    elif token_plain:
        if cipher is None:
            raise RuntimeError("Chưa có khóa mã hóa để lưu token GitHub.")
        data["token_enc"] = cipher.encrypt(token_plain.encode()).decode()

    data = _normalize_settings(data)
    _write_json(settings_path(config_dir), data, sensitive=True)
    return data


def decrypt_token(settings, cipher):
    encoded = str((settings or {}).get("token_enc") or "")
    if not encoded:
        return ""
    if cipher is None:
        return ""
    try:
        return cipher.decrypt(encoded.encode()).decode()
    except Exception:
        return ""


def settings_for_view(settings):
    """Settings safe to pass to a template (never the encrypted token)."""
    data = dict(settings or {})
    data.pop("token_enc", None)
    data["token_set"] = bool((settings or {}).get("token_enc"))
    return data


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

def default_state():
    return {
        "checked_at": "",
        "ok": False,
        "error": "",
        "update_available": False,
        "compare_mode": "",
        "current_version": "",
        "latest_version": "",
        "latest_tag": "",
        "latest_commit": "",
        "latest_url": "",
        "published_at": "",
        "notes": "",
        "installed_commit": "",
        "apply_status": "idle",
        "apply_message": "",
        "apply_started_at": "",
        "applied_at": "",
    }


def _read_daemon_state(shared_dir=None):
    """Read the daemon result without confusing it with panel state."""
    path = os.path.join(shared_dir or _shared_dir(), "update-state.json")
    data = _read_json(path)
    return data if isinstance(data, dict) else {}


def _daemon_result_for(state, shared_dir=None):
    """Return a daemon terminal result belonging to this apply request."""
    daemon = _read_daemon_state(shared_dir)
    status = str(daemon.get("status") or "")
    if status not in {"success", "failed", "rejected"}:
        return daemon
    started = _parse_iso((state or {}).get("apply_started_at"))
    daemon_time = daemon.get("timestamp")
    if started is not None and daemon_time:
        try:
            if float(daemon_time) < started.timestamp() - 5:
                return {}
        except (TypeError, ValueError):
            return {}
    target = str((state or {}).get("latest_version") or "")
    daemon_target = str(daemon.get("target_version") or "")
    result = daemon.get("result") or {}
    result_target = str(result.get("new_version") or "") if isinstance(result, dict) else ""
    if target and daemon_target and daemon_target != target and result_target != target:
        return {}
    return daemon


def _reconcile_state(state, config_dir=None, app_dir=None):
    """Merge daemon outcome and actual VERSION into the panel state."""
    data = default_state()
    data.update(state or {})
    current = read_version(app_dir)
    data["current_version"] = current
    if data.get("apply_status") in ("queued", "running"):
        daemon = _daemon_result_for(data, _shared_dir())
        daemon_status = str(daemon.get("status") or "")
        result = daemon.get("result") or {}
        if daemon_status in {"success", "failed", "rejected"}:
            message = str(daemon.get("message") or "")
            if isinstance(result, dict):
                message = str(result.get("message") or message)
                rollback_ok = result.get("rollback_ok")
                if daemon_status == "failed" and rollback_ok is True:
                    data["apply_status"] = "rollback_success"
                elif daemon_status == "failed" and rollback_ok is False:
                    data["apply_status"] = "rollback_failed"
                else:
                    data["apply_status"] = "success" if daemon_status == "success" else "error"
            else:
                data["apply_status"] = "success" if daemon_status == "success" else "error"
            data["apply_message"] = message[:500]
            if data["apply_status"] == "success":
                data["applied_at"] = data.get("applied_at") or _now_iso()
            data["apply_started_at"] = ""
    latest = str(data.get("latest_version") or "")
    if latest:
        data["update_available"] = is_newer(latest, current)
    elif data.get("compare_mode") == "commit":
        data["update_available"] = bool(
            data.get("latest_commit") and
            data.get("latest_commit") != data.get("installed_commit"))
    if config_dir is not None and data != state:
        save_state(data, config_dir)
    return data


def load_state(config_dir=None, app_dir=None):
    state = default_state()
    state.update(_read_json(state_path(config_dir)))
    state = _reconcile_state(state, config_dir, app_dir)
    if state.get("apply_status") in ("queued", "running"):
        started = _parse_iso(state.get("apply_started_at"))
        if started is None or (datetime.now(timezone.utc) - started) > timedelta(
                minutes=STALE_APPLY_MINUTES):
            state["apply_status"] = "error"
            state["apply_message"] = (
                "Tiến trình cập nhật trước không hoàn tất hoặc bị gián đoạn."
            )
    return state


def save_state(state, config_dir=None):
    data = default_state()
    data.update(state or {})
    with _state_lock:
        _write_json(state_path(config_dir), data, sensitive=False)
    return data


def checked_due(state, interval_minutes):
    checked = _parse_iso((state or {}).get("checked_at"))
    if checked is None:
        return True
    minutes = _clamp_int(interval_minutes, 60, 5, 1440)
    return (datetime.now(timezone.utc) - checked) >= timedelta(minutes=minutes)


# ---------------------------------------------------------------------------
# GitHub API
# ---------------------------------------------------------------------------

_REPO_PART_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}")
_BRANCH_RE = re.compile(r"[A-Za-z0-9._/-]{1,200}")


def _validate_repo(settings):
    owner = str((settings or {}).get("repo_owner") or "").strip()
    repo = str((settings or {}).get("repo_name") or "").strip()
    if not owner or not repo:
        raise UpdateError("Chưa cấu hình GitHub repo (owner/name).")
    if not _REPO_PART_RE.fullmatch(owner) or not _REPO_PART_RE.fullmatch(repo):
        raise UpdateError("Tên owner/repo không hợp lệ.")
    return owner, repo


def _validate_branch(settings):
    branch = str((settings or {}).get("branch") or "main").strip() or "main"
    if (not _BRANCH_RE.fullmatch(branch) or branch.startswith("/")
            or branch.startswith("-") or ".." in branch
            or branch.endswith("/")):
        raise UpdateError("Tên branch không hợp lệ.")
    return branch


def _github_get(url, token="", timeout=15):
    req = urllib.request.Request(url)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", USER_AGENT)
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            payload = response.read(1024 * 1024)
        return json.loads(payload.decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        status = int(getattr(exc, "code", 0) or 0)
        if status == 401:
            message = "GitHub từ chối token (401). Kiểm tra token và quyền repo."
        elif status == 403:
            message = "GitHub chặn truy cập hoặc token thiếu quyền (403)."
        elif status == 404:
            message = (
                "Không tìm thấy repo/branch/release (404). "
                "Với repo private, cần token hợp lệ có quyền đọc."
            )
        else:
            message = "GitHub trả về HTTP %s." % status
        raise UpdateError(message, status) from None
    except urllib.error.URLError as exc:
        raise UpdateError("Không kết nối được GitHub: %s" % getattr(
            exc, "reason", exc)) from None
    except TimeoutError:
        raise UpdateError("GitHub phản hồi quá chậm (timeout).") from None
    except ValueError:
        raise UpdateError("GitHub trả về dữ liệu không hợp lệ.") from None


def _fetch_branch_info(base_url, settings, token, timeout):
    branch = _validate_branch(settings)
    data = _github_get(
        base_url + "/commits/" + urllib.parse.quote(branch, safe=""),
        token, timeout,
    )
    if not isinstance(data, dict):
        raise UpdateError("GitHub không trả về dữ liệu commit hợp lệ.")
    commit = str(data.get("sha") or "")
    if not commit:
        raise UpdateError("GitHub không trả về commit của branch.")
    inner = data.get("commit") or {}
    committer = inner.get("committer") or {}
    message = (inner.get("message") or "").strip()
    first_line = message.splitlines()[0] if message else ""
    return {
        "kind": "branch",
        "version": "",
        "tag": "",
        "commit": commit,
        "url": str(data.get("html_url") or ""),
        "published_at": str(committer.get("date") or ""),
        "notes": first_line[:MAX_NOTES],
    }


_CHECKSUM_TEXT_HOSTS = {"github.com", "objects.githubusercontent.com",
                        "release-assets.githubusercontent.com"}
_MAX_CHECKSUM_BYTES = 64 * 1024


def _download_small_text(url, timeout=15):
    """Download a small public text asset (the .sha256 file) from GitHub."""
    parts = urllib.parse.urlsplit(str(url or ""))
    if parts.scheme != "https" or parts.hostname not in _CHECKSUM_TEXT_HOSTS:
        raise UpdateError("URL checksum không hợp lệ: %s" % url)
    req = urllib.request.Request(url)
    req.add_header("User-Agent", "RelayManager-Updater")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            final = urllib.parse.urlsplit(resp.geturl())
            if final.scheme != "https" or final.hostname not in _CHECKSUM_TEXT_HOSTS:
                raise UpdateError("Checksum redirect tới host không được phép")
            data = resp.read(_MAX_CHECKSUM_BYTES + 1)
    except UpdateError:
        raise
    except Exception as exc:
        raise UpdateError("Không tải được file checksum: %s" % str(exc)[:200]) from None
    if len(data) > _MAX_CHECKSUM_BYTES:
        raise UpdateError("File checksum quá lớn")
    return data.decode("utf-8", "replace")


def fetch_remote_info(settings, token="", timeout=15):
    """Query GitHub for the newest release/tag (or branch HEAD)."""
    owner, repo = _validate_repo(settings)

    # Branch mode uses legacy implementation
    if str((settings or {}).get("mode") or "") == "branch":
        base_url = "%s/repos/%s/%s" % (
            GITHUB_API, urllib.parse.quote(owner), urllib.parse.quote(repo))
        return _fetch_branch_info(base_url, settings, token, timeout)

    # Release mode: use github_api module for stable releases
    try:
        release = get_latest_stable_release(owner=owner, repo=repo)
        if release and isinstance(release, dict):
            tag_name = str(release.get("tag_name") or "")
            if tag_name and is_stable_version_tag(tag_name):
                # Extract assets list and find tarball
                assets = release.get("assets", [])
                asset_url = ""
                checksum = ""
                asset_error = ""
                try:
                    # Public repo: queue never carries auth -> browser URLs.
                    picked = select_release_assets(assets, tag_name, False)
                    checksum = parse_checksum_text(
                        _download_small_text(picked["checksum_url"], timeout),
                        picked["tarball_name"])
                    asset_url = picked["tarball_url"]
                except ReleaseFormatError as exc:
                    asset_error = str(exc)
                except UpdateError as exc:
                    asset_error = exc.message

                return {
                    "kind": "release",
                    "version": tag_name,
                    "tag": tag_name,
                    "commit": str(release.get("target_commitish") or ""),
                    "url": str(release.get("html_url") or ""),
                    "published_at": str(release.get("published_at") or ""),
                    "notes": str(release.get("body") or "")[:MAX_NOTES],
                    "assets": assets,
                    "asset_url": asset_url,
                    "checksum": checksum,  # from the release's .sha256 asset
                    "asset_error": asset_error,
                }
    except GitHubRateLimitError as exc:
        raise UpdateError(str(exc)) from None
    except GitHubAPIError as exc:
        raise UpdateError("Không thể lấy thông tin release từ GitHub: %s" % exc) from None

    # Release mode is deliberately release-only.  A missing stable Release is
    # not evidence of an update and must never fall back to a tag or branch.
    return {
        "kind": "release",
        "version": "",
        "tag": "",
        "commit": "",
        "url": "",
        "published_at": "",
        "notes": "Chưa có stable Release hợp lệ.",
        "assets": [],
        "asset_url": "",
        "checksum": "",
        "asset_error": "Chưa có stable Release có tag phiên bản hợp lệ.",
    }


def evaluate_update(remote, current_version, state, local_commit=""):
    """Decide whether the remote ref is newer than the local panel."""
    installed_commit = str((state or {}).get("installed_commit") or "") or str(
        local_commit or "")
    remote_version = str((remote or {}).get("version") or "")
    if remote_version:
        return {
            "update_available": is_newer(remote_version, current_version),
            "compare_mode": "version",
            "installed_commit": installed_commit,
        }
    remote_commit = str((remote or {}).get("commit") or "")
    return {
        "update_available": bool(remote_commit and remote_commit != installed_commit),
        "compare_mode": "commit",
        "installed_commit": installed_commit,
    }


def run_check(settings=None, cipher=None, current_version=None, app_dir=None,
              config_dir=None, timeout=15, persist=True):
    """Check GitHub once, update and return the state dict."""
    config_dir = _cfg_dir(config_dir)
    app_dir = app_dir or _config["app_dir"]
    cipher = cipher if cipher is not None else _config["cipher"]
    settings = settings if settings is not None else load_settings(config_dir)
    current_version = current_version or read_version(app_dir)
    state = load_state(config_dir, app_dir)
    previous_available = bool(state.get("update_available"))
    previous_latest = str(state.get("latest_version")
                          or state.get("latest_commit") or "")
    checked_at = _now_iso()

    try:
        token = decrypt_token(settings, cipher)
        remote = fetch_remote_info(settings, token, timeout)
        decision = evaluate_update(
            remote, current_version, state, local_git_commit(app_dir))
        state.update({
            "checked_at": checked_at,
            "ok": True,
            "error": "",
            "current_version": current_version,
            "update_available": decision["update_available"],
            "compare_mode": decision["compare_mode"],
            "installed_commit": decision["installed_commit"],
            "latest_version": str(remote.get("version") or ""),
            "latest_tag": str(remote.get("tag") or ""),
            "latest_commit": str(remote.get("commit") or ""),
            "latest_url": str(remote.get("url") or ""),
            "latest_asset_url": str(remote.get("asset_url") or ""),
            "latest_checksum": str(remote.get("checksum") or ""),
            "latest_asset_error": str(remote.get("asset_error") or ""),
            "published_at": str(remote.get("published_at") or ""),
            "notes": str(remote.get("notes") or "")[:MAX_NOTES],
        })
    except UpdateError as exc:
        state.update({
            "checked_at": checked_at,
            "ok": False,
            "error": exc.message,
            "current_version": current_version,
        })
    except Exception as exc:  # never let a check crash the panel
        state.update({
            "checked_at": checked_at,
            "ok": False,
            "error": "Lỗi kiểm tra cập nhật: %s" % str(exc)[:300],
            "current_version": current_version,
        })

    if persist:
        save_state(state, config_dir)
    if state.get("ok") and state.get("update_available"):
        latest = state.get("latest_version") or str(
            state.get("latest_commit") or "")[:7]
        # Notify only on transition to a *new* newer-version, not every check.
        if not previous_available or latest != previous_latest:
            _notify("Cập nhật Panel", "Có bản cập nhật mới: %s" % latest,
                    "info")
    elif not state.get("ok"):
        _log_activity("UPDATE_CHECK_ERROR",
                      "Kiểm tra cập nhật thất bại: %s"
                      % str(state.get("error") or "")[:200], "ERROR")
    return state


def get_badge(config_dir=None):
    state = load_state(config_dir)
    if state.get("update_available"):
        version = str(state.get("latest_version") or "")
        if not version and state.get("latest_commit"):
            version = str(state["latest_commit"])[:7]
        return {"available": True, "version": version, "url": "/update"}
    return {"available": False, "version": "", "url": "/update"}


# ---------------------------------------------------------------------------
# Manual update (git pull --ff-only, optional service restart)
# ---------------------------------------------------------------------------

def _short_error(text, limit=400):
    cleaned = " ".join(str(text or "").split())
    return cleaned[-limit:] if cleaned else "Không có chi tiết lỗi."


def build_download_url(owner, repo, version, mode="release"):
    """Build GitHub tarball download URL for public repos."""
    if mode == "branch":
        return f"https://github.com/{owner}/{repo}/archive/refs/heads/{version}.tar.gz"
    # Release/tag mode
    return f"https://github.com/{owner}/{repo}/archive/refs/tags/{version}.tar.gz"


def download_tarball(url, token="", timeout=180):
    """Download tarball from GitHub to temp file, return path."""
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"token {token}"

    try:
        resp = requests.get(url, headers=headers, timeout=timeout, stream=True)
        if resp.status_code != 200:
            raise UpdateError(
                f"Tải tarball thất bại (HTTP {resp.status_code}): {url}",
                resp.status_code)

        # Check Content-Length header for size limit
        content_length = resp.headers.get("Content-Length")
        if content_length and int(content_length) > MAX_TARBALL_SIZE:
            raise UpdateError(
                f"Tarball quá lớn ({int(content_length) // (1024*1024)}MB, giới hạn {MAX_TARBALL_SIZE // (1024*1024)}MB)",
                0)

        # Write to temp file with size check
        fd, path = tempfile.mkstemp(suffix=".tar.gz", prefix="relay-update-")
        try:
            downloaded = 0
            with os.fdopen(fd, "wb") as f:
                for chunk in resp.iter_content(chunk_size=8192):
                    if chunk:
                        downloaded += len(chunk)
                        if downloaded > MAX_TARBALL_SIZE:
                            raise UpdateError(
                                f"Tarball vượt quá giới hạn {MAX_TARBALL_SIZE // (1024*1024)}MB",
                                0)
                        f.write(chunk)
            return path
        except Exception:
            try:
                os.unlink(path)
            except Exception:
                pass
            raise
    except requests.RequestException as exc:
        raise UpdateError(f"Lỗi tải tarball: {exc}", 0)


def safe_extract(tarball_path, dest_dir):
    """Extract tarball safely to dest_dir, return extracted root folder name."""
    import tarfile

    if not os.path.exists(dest_dir):
        os.makedirs(dest_dir, mode=0o755)

    try:
        with tarfile.open(tarball_path, "r:gz") as tar:
            # Security: check all members are safe
            for member in tar.getmembers():
                # Block absolute paths
                if member.name.startswith("/"):
                    raise UpdateError(
                        f"Tarball chứa đường dẫn tuyệt đối: {member.name}", 0)

                # Block path traversal
                if ".." in member.name:
                    raise UpdateError(
                        f"Tarball chứa path traversal: {member.name}", 0)

                # Block symlinks (security risk)
                if member.issym() or member.islnk():
                    raise UpdateError(
                        f"Tarball chứa symlink (không cho phép): {member.name}", 0)

                # Verify path resolves within dest_dir (use commonpath to prevent prefix attacks)
                target_path = os.path.join(dest_dir, member.name)
                real_target = os.path.realpath(target_path)
                real_dest = os.path.realpath(dest_dir)
                try:
                    common = os.path.commonpath([real_target, real_dest])
                    if common != real_dest:
                        raise UpdateError(
                            f"Tarball cố gắng ghi ra ngoài thư mục staging: {member.name}", 0)
                except (ValueError, TypeError):
                    # Different drives on Windows, or invalid paths
                    raise UpdateError(
                        f"Tarball chứa đường dẫn không hợp lệ: {member.name}", 0)

            tar.extractall(dest_dir)

            # Find root folder (GitHub tarballs have single root dir)
            members = tar.getmembers()
            if not members:
                raise UpdateError("Tarball rỗng", 0)
            root = members[0].name.split("/")[0]
            return root
    except tarfile.TarError as exc:
        raise UpdateError(f"Giải nén tarball thất bại: {exc}", 0)


def verify_staging(staging_path):
    """Verify extracted staging directory has VERSION and valid Python syntax."""
    # Check VERSION file exists
    version_file = os.path.join(staging_path, "VERSION")
    if not os.path.isfile(version_file):
        raise UpdateError("Staging thiếu file VERSION", 0)

    try:
        with open(version_file, "r", encoding="utf-8") as f:
            version = f.read().strip()
        if not version:
            raise UpdateError("File VERSION rỗng", 0)
    except Exception as exc:
        raise UpdateError(f"Đọc VERSION thất bại: {exc}", 0)

    # Basic syntax check on main.py
    main_py = os.path.join(staging_path, "app", "main.py")
    if os.path.isfile(main_py):
        try:
            with open(main_py, "rb") as f:
                compile(f.read(), main_py, "exec")
        except SyntaxError as exc:
            raise UpdateError(f"Lỗi cú pháp app/main.py: {exc}", 0)

    return version


def create_backup(app_dir, backups_dir):
    """Create timestamped backup tarball of SOURCE CODE ONLY (exclude config/, data/, logs/, etc)."""
    import tarfile

    if not os.path.exists(backups_dir):
        os.makedirs(backups_dir, mode=0o755)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_name = f"relay-manager-code-{timestamp}.tar.gz"
    backup_path = os.path.join(backups_dir, backup_name)

    try:
        with tarfile.open(backup_path, "w:gz") as tar:
            # Only backup source code files, skip protected directories
            for item in os.listdir(app_dir):
                item_path = os.path.join(app_dir, item)
                if item not in PROTECTED_DIRS and not item.endswith('.db'):
                    tar.add(item_path, arcname=os.path.join(os.path.basename(app_dir), item))
        return backup_path
    except Exception as exc:
        raise UpdateError(f"Tạo backup thất bại: {exc}", 0)


def apply_update(settings, app_dir=None, config_dir=None):
    """Download GitHub release tarball, stage, verify, backup, deploy atomically.

    ⚠️  LEGACY IMPLEMENTATION - BLOCKING EXECUTION IN GUNICORN WORKER

    This function runs synchronously and will block the Gunicorn worker during:
    - Tarball download (network I/O, ~10-60s)
    - Service restart (systemctl, ~5-10s)
    - Health check polling (up to 60s)

    PROBLEM: Restarting relay-manager.service kills this worker mid-execution,
    causing incomplete updates and inconsistent state.

    MIGRATION PATH:
    1. Deploy standalone updater daemon (see updater/daemon.py)
    2. Replace calls to apply_update() with apply_update_queue_based()
    3. Queue-based approach returns immediately, daemon processes update independently

    See: updater/queue.py for non-blocking implementation
    """
    app_dir = app_dir or _config["app_dir"]
    config_dir = _cfg_dir(config_dir)
    state = load_state(config_dir, app_dir)
    lock_fd = None

    def _fail(message):
        state.update({
            "apply_status": "error",
            "apply_message": message,
            "apply_started_at": "",
        })
        save_state(state, config_dir)
        _log_activity("UPDATE_APPLY_ERROR", message, "ERROR")
        _notify("Cập nhật Panel thất bại", message, "error")
        if lock_fd is not None:
            _release_apply_lock(lock_fd, config_dir)
        return {"ok": False, "message": message, "state": state}

    # Acquire inter-process lock to prevent concurrent updates
    try:
        lock_fd = _acquire_apply_lock(config_dir)
    except UpdateError as exc:
        return _fail(exc.message)

    if not (settings or {}).get("apply_enabled"):
        return _fail("Cập nhật thủ công đang bị tắt trong cấu hình.")

    # Validate settings
    try:
        owner, repo = _validate_repo(settings)
        mode = str((settings or {}).get("mode", "release"))
        if mode not in ("release", "branch"):
            mode = "release"
    except UpdateError as exc:
        return _fail(exc.message)

    # Determine what version to download
    if not state.get("update_available"):
        return _fail("Chưa có bản cập nhật mới để áp dụng.")

    target_version = state.get("latest_version") or state.get("latest_commit", "")
    if not target_version:
        return _fail("Không xác định được phiên bản cần tải.")

    # If mode is branch, use branch name instead
    if mode == "branch":
        target_version = _validate_branch(settings)

    # Get token if available
    cipher = _config.get("cipher")
    token = decrypt_token(settings, cipher) if cipher else ""

    # Mark as running
    state.update({
        "apply_status": "running",
        "apply_message": "Đang tải mã nguồn mới từ GitHub...",
        "apply_started_at": _now_iso(),
    })
    save_state(state, config_dir)

    tarball_path = None
    staging_root = None

    try:
        # Step 1: Download tarball
        download_url = build_download_url(owner, repo, target_version, mode)
        tarball_path = download_tarball(download_url, token, timeout=180)

        state["apply_message"] = "Đang giải nén mã nguồn..."
        save_state(state, config_dir)

        # Step 2: Extract to staging
        staging_base = tempfile.mkdtemp(prefix="relay-staging-")
        root_folder = safe_extract(tarball_path, staging_base)
        staging_path = os.path.join(staging_base, root_folder)
        staging_root = staging_base

        state["apply_message"] = "Đang kiểm tra tính hợp lệ..."
        save_state(state, config_dir)

        # Step 3: Verify staging
        new_version = verify_staging(staging_path)

        state["apply_message"] = "Đang sao lưu phiên bản hiện tại..."
        save_state(state, config_dir)

        # Step 4: Create backup
        backups_dir = os.path.join(os.path.dirname(app_dir), "backups")
        backup_path = create_backup(app_dir, backups_dir)

        state["apply_message"] = "Đang triển khai mã nguồn mới..."
        save_state(state, config_dir)

        # Step 5: Atomic deploy - PRESERVE config/, data/, logs/, backups/, venv/
        # Strategy: Move protected dirs to temp, copy new code, restore protected dirs
        import shutil

        # Move protected directories to temp location
        temp_protected = tempfile.mkdtemp(prefix="relay-protected-")
        protected_moved = []

        try:
            # Step 5a: Save protected directories
            for pdir in PROTECTED_DIRS:
                src = os.path.join(app_dir, pdir)
                if os.path.exists(src):
                    dst = os.path.join(temp_protected, pdir)
                    shutil.move(src, dst)
                    protected_moved.append(pdir)

            # Step 5b: Save database files
            for item in os.listdir(app_dir):
                if item.endswith('.db'):
                    src = os.path.join(app_dir, item)
                    dst = os.path.join(temp_protected, item)
                    shutil.move(src, dst)
                    protected_moved.append(item)

            # Step 5c: Remove old source code files (NOT protected dirs)
            for item in os.listdir(app_dir):
                item_path = os.path.join(app_dir, item)
                if os.path.isfile(item_path):
                    os.unlink(item_path)
                elif os.path.isdir(item_path):
                    shutil.rmtree(item_path)

            # Step 5d: Copy new source code from staging
            for item in os.listdir(staging_path):
                src = os.path.join(staging_path, item)
                dst = os.path.join(app_dir, item)
                if os.path.isfile(src):
                    shutil.copy2(src, dst)
                elif os.path.isdir(src):
                    shutil.copytree(src, dst)

            # Step 5e: Restore protected directories
            for pdir in protected_moved:
                src = os.path.join(temp_protected, pdir)
                dst = os.path.join(app_dir, pdir)
                shutil.move(src, dst)

            # Cleanup temp protected dir
            if os.path.exists(temp_protected):
                shutil.rmtree(temp_protected)

        except Exception as deploy_error:
            # ROLLBACK: Restore from backup tarball (NOT from protected dirs)
            state["apply_message"] = f"Triển khai thất bại, đang rollback: {_short_error(str(deploy_error))}"
            save_state(state, config_dir)

            try:
                # Restore protected dirs first
                for pdir in protected_moved:
                    src = os.path.join(temp_protected, pdir)
                    dst = os.path.join(app_dir, pdir)
                    if os.path.exists(src) and not os.path.exists(dst):
                        shutil.move(src, dst)

                # Extract backup over app_dir (only source code)
                with tarfile.open(backup_path, "r:gz") as tar:
                    # Remove newly copied files first
                    for item in os.listdir(app_dir):
                        if item not in PROTECTED_DIRS and not item.endswith('.db'):
                            item_path = os.path.join(app_dir, item)
                            if os.path.isfile(item_path):
                                os.unlink(item_path)
                            elif os.path.isdir(item_path):
                                shutil.rmtree(item_path)

                    # Extract backup (will create relay-manager/ subdir)
                    tar.extractall(os.path.dirname(app_dir))
                    backup_extracted = os.path.join(os.path.dirname(app_dir), "relay-manager")

                    # Move files from backup to app_dir
                    for item in os.listdir(backup_extracted):
                        if item not in PROTECTED_DIRS:
                            src = os.path.join(backup_extracted, item)
                            dst = os.path.join(app_dir, item)
                            if os.path.exists(dst):
                                if os.path.isfile(dst):
                                    os.unlink(dst)
                                else:
                                    shutil.rmtree(dst)
                            shutil.move(src, dst)

                    shutil.rmtree(backup_extracted)

                # Cleanup
                if os.path.exists(temp_protected):
                    shutil.rmtree(temp_protected)

            except Exception as rollback_error:
                # Rollback also failed - CRITICAL
                _log_activity("UPDATE_ROLLBACK_FAILED",
                             f"Rollback thất bại: {rollback_error}. Backup: {backup_path}",
                             "CRITICAL")

            raise UpdateError(f"Triển khai thất bại: {deploy_error}", 0)

        # Step 6: Update state (deployment successful)
        disk_version = read_version(app_dir)
        message = f"Đã cập nhật lên phiên bản {new_version}."

        # Step 7: Restart services if enabled
        restart = bool((settings or {}).get("apply_restart")) and (
            _restart_argv((settings or {}).get("restart_command")) is not None)

        if restart:
            state["apply_message"] = message + " Đang khởi động lại dịch vụ..."
            state["apply_status"] = "running"  # Still running until health check
            save_state(state, config_dir)

            _spawn_restart(settings.get("restart_command"))

            # Wait for Gunicorn to restart and perform health check
            state["apply_message"] = message + " Đang kiểm tra dịch vụ..."
            save_state(state, config_dir)

            if not _check_health():
                # Health check failed - ROLLBACK
                state["apply_message"] = "Dịch vụ không khởi động được, đang rollback..."
                save_state(state, config_dir)

                try:
                    # Extract backup over app_dir
                    with tarfile.open(backup_path, "r:gz") as tar:
                        tar.extractall(os.path.dirname(app_dir))

                    # Restart again with old code
                    _spawn_restart(settings.get("restart_command"))
                    time.sleep(5)

                    rollback_message = f"Rollback hoàn tất. Health check thất bại sau khi cập nhật lên {new_version}."
                    state.update({
                        "apply_status": "error",
                        "apply_message": rollback_message,
                        "applied_at": _now_iso(),
                    })
                    save_state(state, config_dir)
                    _log_activity("UPDATE_ROLLBACK_HEALTH_FAILED", rollback_message, "ERROR")
                    _notify("Rollback sau health check thất bại", rollback_message, "warning")

                except Exception as rollback_error:
                    _log_activity("UPDATE_ROLLBACK_FAILED",
                                 f"Rollback thất bại: {rollback_error}. Backup: {backup_path}",
                                 "CRITICAL")

                return {"ok": False, "message": rollback_message, "state": state}

            # Health check passed
            message = message + " Dịch vụ đã khởi động lại và hoạt động bình thường."

            # Mark as success
            state.update({
                "apply_status": "success",
                "apply_message": message,
                "apply_started_at": "",
                "applied_at": _now_iso(),
                "current_version": disk_version,
                "update_available": False,
            })
            save_state(state, config_dir)

            _log_activity("UPDATE_APPLY",
                          f"Đã cập nhật lên {new_version}, đã restart dịch vụ", "INFO")

            _notify("Cập nhật Panel thành công", state["apply_message"], "success")
            return {"ok": True, "message": state["apply_message"], "state": state}
        else:
            state.update({
                "apply_status": "success",
                "apply_message": message + " Hãy khởi động lại dịch vụ để áp dụng.",
                "apply_started_at": "",
                "applied_at": _now_iso(),
                "current_version": disk_version,
                "update_available": False,
            })
            save_state(state, config_dir)
            _log_activity("UPDATE_APPLY",
                          f"Đã cập nhật lên {new_version}, cần restart thủ công", "INFO")

            _notify("Cập nhật Panel thành công", state["apply_message"], "success")
            return {"ok": True, "message": state["apply_message"], "state": state}

    except UpdateError as exc:
        return _fail(exc.message)
    except Exception as exc:
        return _fail(f"Lỗi không mong đợi: {_short_error(str(exc))}")
    finally:
        # Release inter-process lock
        if lock_fd is not None:
            _release_apply_lock(lock_fd, config_dir)
        # Cleanup temp files
        if tarball_path and os.path.exists(tarball_path):
            try:
                os.unlink(tarball_path)
            except Exception:
                pass
        if staging_root and os.path.exists(staging_root):
            try:
                import shutil
                shutil.rmtree(staging_root)
            except Exception:
                pass


# Only these exact argv lists may ever be executed from the panel. The setting
# is user-editable, so anything else (pipes, other units, other binaries) is
# refused instead of being run.
_ALLOWED_RESTART_ARGV = (
    ("systemctl", "restart", "relay-manager"),
    ("systemctl", "restart", "relay-manager.service"),
    ("sudo", "systemctl", "restart", "relay-manager"),
    ("sudo", "systemctl", "restart", "relay-manager.service"),
)


def _restart_argv(command):
    """Return the argv list if ``command`` is an allowed restart command."""
    try:
        args = tuple(shlex.split(str(command or "")))
    except ValueError:
        return None
    return list(args) if args in _ALLOWED_RESTART_ARGV else None


def _spawn_restart(command):
    """Spawn an allow-listed restart command in a thread after 2s delay."""
    args = _restart_argv(command)
    if not args:
        _log_activity("UPDATE_RESTART_REFUSED",
                      "Lệnh khởi động lại không nằm trong danh sách cho phép.",
                      "WARNING")
        return False

    def _later():
        time.sleep(2)  # let the HTTP response finish first
        try:
            subprocess.Popen(args, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        except Exception:
            pass

    threading.Thread(target=_later, daemon=True, name="update-panel-restart").start()
    return True


# ---------------------------------------------------------------------------
# Background auto-check
# ---------------------------------------------------------------------------

def _background_loop(config_dir, app_dir):
    time.sleep(20)  # do not race the panel at startup
    while True:
        try:
            settings = load_settings(config_dir)
            if (settings.get("enabled") and settings.get("repo_owner")
                    and settings.get("repo_name")):
                state = load_state(config_dir)
                if checked_due(state, settings.get("check_interval_minutes")):
                    run_check(settings, _config["cipher"], None, app_dir,
                              config_dir)
        except Exception:
            pass
        time.sleep(60)


# ---------------------------------------------------------------------------
# CSRF (scoped to update-panel POST routes; the main app has no global CSRF)
# ---------------------------------------------------------------------------

def _csrf_token():
    token = session.get("update_csrf_token")
    if not token:
        token = secrets.token_urlsafe(24)
        session["update_csrf_token"] = token
    return token


@_bp.before_request
def _check_csrf():
    if request.method in ("POST", "PUT", "DELETE"):
        supplied = request.form.get("csrf_token", "")
        expected = session.get("update_csrf_token", "")
        if not expected or not supplied or not secrets.compare_digest(
                supplied, expected):
            flash("Phiên không hợp lệ, hãy thử lại.")
            return redirect(url_for("update_panel.page"))
    return None


# ---------------------------------------------------------------------------
# Flask routes
# ---------------------------------------------------------------------------

@_bp.get("/update")
@login_required
def page():
    settings = load_settings()
    state = load_state()
    return render_template(
        "update_panel.html",
        settings=settings_for_view(settings),
        state=state,
        current_version=read_version(),
        csrf_token=_csrf_token(),
    )


def _shared_dir() -> str:
    """Shared directory used for queue, heartbeat, history and daemon state."""
    return _config.get("shared_dir") or DEFAULT_SHARED_DIR


def _heartbeat_path() -> str:
    """Full path of the daemon heartbeat file (not the directory)."""
    return os.path.join(_shared_dir(), HEARTBEAT_FILENAME)


def _daemon_status_payload():
    """Return the daemon state file fields used by the status API."""
    daemon = _read_daemon_state(_shared_dir())
    result = daemon.get("result") if isinstance(daemon.get("result"), dict) else {}
    return {
        "daemon_result": str(daemon.get("status") or ""),
        "daemon_result_message": str(
            result.get("message") or daemon.get("message") or "")[:500],
        "daemon_result_timestamp": daemon.get("timestamp"),
        "daemon_result_target": str(
            result.get("new_version") or daemon.get("target_version") or ""),
    }


@_bp.get("/update/api/status")
@login_required
def api_status():
    daemon_alive = False
    daemon_pid = None
    daemon_status = None
    daemon_progress = None
    daemon_step = None

    try:
        heartbeat_file = _heartbeat_path()
        daemon_alive = is_daemon_alive(heartbeat_file)
        if daemon_alive:
            # Read detailed info from heartbeat file
            from updater.heartbeat import read_heartbeat
            heartbeat_data = read_heartbeat(heartbeat_file)
            if heartbeat_data:
                daemon_pid = heartbeat_data.get("pid")
                daemon_status = heartbeat_data.get("status")
                daemon_progress = heartbeat_data.get("progress")
                daemon_step = heartbeat_data.get("step")
    except Exception:
        pass  # Daemon status unavailable, continue with daemon_alive=False

    # Get service status (cached, non-blocking)
    from updater.service_status import get_service_status
    services = get_service_status(use_cache=True)

    state = load_state()
    payload = {
        "ok": True,
        "app_version": read_version(),
        "apply_enabled": bool(load_settings().get("apply_enabled")),
        "applying": _apply_lock.locked(),
        "daemon_alive": daemon_alive,
        "daemon_pid": daemon_pid,
        "daemon_status": daemon_status,
        "daemon_progress": daemon_progress,
        "daemon_step": daemon_step,
        "state": state,
        "services": services,
    }
    payload.update(_daemon_status_payload())
    return jsonify(payload)


@_bp.post("/update/check")
@login_required
def check():
    state = run_check()
    if state.get("ok"):
        if state.get("update_available"):
            latest = state.get("latest_version") or str(
                state.get("latest_commit") or "")[:7]
            flash("Có bản cập nhật mới: %s" % latest)
        else:
            flash("Panel đang ở bản mới nhất.")
    else:
        flash("Kiểm tra cập nhật thất bại: %s" % state.get("error", ""))
    return redirect(url_for("update_panel.page"))


@_bp.post("/update/save")
@login_required
def save():
    try:
        save_settings(
            request.form,
            token_plain=request.form.get("github_token", ""),
            cipher=_config["cipher"],
            clear_token=request.form.get("clear_token") == "1",
        )
        flash("Đã lưu cấu hình Update Panel.")
    except Exception as exc:
        flash("Không lưu được cấu hình: %s" % str(exc)[:200])
    return redirect(url_for("update_panel.page"))


@_bp.post("/update/apply")
@login_required
def apply():
    """Submit update request to queue (non-blocking, processed by daemon)."""
    config_dir = _cfg_dir()
    settings = load_settings(config_dir)
    state = load_state(config_dir)

    # Validation checks (keep authentication and CSRF from decorator)
    if not settings.get("apply_enabled"):
        flash("Cập nhật thủ công đang bị tắt trong cấu hình.")
        return redirect(url_for("update_panel.page"))

    if not state.get("update_available"):
        flash("Không có bản cập nhật để áp dụng. Hãy kiểm tra lại phiên bản hiện tại.")
        return redirect(url_for("update_panel.page"))

    current_version = read_version()
    target_version = str(state.get("latest_version") or "")
    if target_version and not is_newer(target_version, current_version):
        state["current_version"] = current_version
        state["update_available"] = False
        save_state(state, config_dir)
        flash("Panel đã là bản mới nhất, không cần cài lại.")
        return redirect(url_for("update_panel.page"))

    # Check if update already queued or running
    if state.get("apply_status") in ("queued", "running"):
        flash("Đã có tiến trình cập nhật đang chạy hoặc đang chờ xử lý.")
        return redirect(url_for("update_panel.page"))

    # Validate repo settings
    try:
        owner, repo = _validate_repo(settings)
        mode = str(settings.get("mode", "release"))
        if mode not in ("release", "branch"):
            mode = "release"
    except UpdateError as exc:
        flash(f"Cấu hình không hợp lệ: {exc.message}")
        return redirect(url_for("update_panel.page"))

    # Get target version
    target_version = state.get("latest_version") or state.get("latest_commit", "")
    if not target_version:
        flash("Không xác định được phiên bản cần tải.")
        return redirect(url_for("update_panel.page"))

    if mode == "branch":
        try:
            target_version = _validate_branch(settings)
        except UpdateError as exc:
            flash(f"Branch không hợp lệ: {exc.message}")
            return redirect(url_for("update_panel.page"))

    # Use the exact Release asset + SHA-256 recorded by the last check.
    # Never fall back to archive/refs/tags (no checksum -> daemon rejects it).
    download_url = str(state.get("latest_asset_url") or "")
    checksum = str(state.get("latest_checksum") or "").strip().lower()
    commit_sha = str(state.get("latest_commit") or "")
    checked_tag = str(state.get("latest_version") or state.get("latest_tag") or "")
    asset_path = urllib.parse.urlsplit(download_url).path
    valid_release_asset = (
        urllib.parse.urlsplit(download_url).scheme == "https"
        and urllib.parse.urlsplit(download_url).hostname == "github.com"
        and "/releases/download/" in asset_path
    )
    if (mode != "release" or not is_stable_version_tag(checked_tag)
            or not valid_release_asset
            or not re.match(r"^[0-9a-f]{64}$", checksum)
            or checked_tag != target_version):
        reason = str(state.get("latest_asset_error") or "")
        flash("Release %s chưa sẵn sàng để cập nhật (thiếu asset .tar.gz hoặc .sha256). %s "
              "Hãy nhấn Kiểm tra cập nhật lại." % (target_version, reason[:200]))
        return redirect(url_for("update_panel.page"))

    # SECURITY: Do NOT pass token/auth_header to queue
    # GitHub Public releases work without authentication
    # If private repo needed, daemon must read encrypted token from config

    # Submit to queue
    shared_dir = _shared_dir()

    try:
        result = submit_update_request(
            target_version=target_version,
            asset_url=download_url,
            checksum=checksum,
            commit_sha=commit_sha,
            shared_dir=shared_dir,
        )

        if result["ok"]:
            # Mark as queued
            state.update({
                "apply_status": "queued",
                "apply_message": f"Đã gửi yêu cầu cập nhật {target_version} đến daemon",
                "apply_started_at": _now_iso(),
            })
            save_state(state, config_dir)
            _log_activity("UPDATE_QUEUED", f"Đã gửi yêu cầu cập nhật {target_version}", "INFO")
            flash(result["message"])
        else:
            flash(f"Không thể gửi yêu cầu cập nhật: {result['message']}")

    except ImportError:
        flash("Module updater.queue chưa được cài đặt. Cần chạy migration trước.")
    except Exception as exc:
        flash(f"Lỗi khi gửi yêu cầu cập nhật: {str(exc)[:200]}")
        _log_activity("UPDATE_QUEUE_ERROR", str(exc)[:200], "ERROR")

    return redirect(url_for("update_panel.page"))


def _inject_update_badge():
    try:
        badge = get_badge()
    except Exception:
        badge = {"available": False, "version": "", "url": "/update"}
    return {"update_badge": badge}


# ---------------------------------------------------------------------------
# Registration (called from app/main.py)
# ---------------------------------------------------------------------------

def init_update_panel(app, cipher=None, app_dir=None, config_dir=None,
                      shared_dir=None, start_background=True, notifier=None,
                      activity_logger=None):
    if cipher is not None:
        _config["cipher"] = cipher
    if app_dir:
        _config["app_dir"] = app_dir
    if config_dir:
        _config["config_dir"] = config_dir
    if shared_dir:
        _config["shared_dir"] = shared_dir
    if notifier is not None:
        _config["notifier"] = notifier
    if activity_logger is not None:
        _config["activity_logger"] = activity_logger
    app.register_blueprint(_bp)
    # App-wide so the sidebar/topbar badge shows on every page.
    app.context_processor(_inject_update_badge)

    global _bg_started
    disabled = os.environ.get("RELAY_UPDATE_DISABLE_AUTOCHECK") == "1"
    if (start_background and not _bg_started and not disabled
            and not app.testing):
        _bg_started = True
        threading.Thread(
            target=_background_loop,
            args=(_config["config_dir"], _config["app_dir"]),
            daemon=True, name="update-panel-checker",
        ).start()


@_bp.get("/update/api/commits")
@login_required
def api_commits():
    """Fetch commit comparison between current and latest version."""
    state = load_state()
    settings = load_settings()
    
    current_commit = state.get("installed_commit", "")
    latest_commit = state.get("latest_commit", "")
    
    if not current_commit or not latest_commit:
        return jsonify({
            "ok": False,
            "error": "Không có thông tin commit để so sánh",
            "commits": [],
        })
    
    if current_commit == latest_commit:
        return jsonify({
            "ok": True,
            "commits": [],
            "total": 0,
        })
    
    try:
        owner, repo = _validate_repo(settings)
        commits = get_commit_comparison(
            base_commit=current_commit,
            head_commit=latest_commit,
            owner=owner,
            repo=repo,
        )
        
        # Format commits for frontend
        formatted_commits = []
        for commit in commits[:50]:  # Limit to 50 commits for display
            commit_data = commit.get("commit", {})
            formatted_commits.append({
                "sha": commit.get("sha", "")[:12],
                "full_sha": commit.get("sha", ""),
                "message": commit_data.get("message", "").split("\n")[0],
                "author": commit_data.get("author", {}).get("name", ""),
                "date": commit_data.get("author", {}).get("date", ""),
                "url": commit.get("html_url", ""),
            })
        
        return jsonify({
            "ok": True,
            "commits": formatted_commits,
            "total": len(commits),
        })
        
    except GitHubRateLimitError as exc:
        return jsonify({
            "ok": False,
            "error": "GitHub API rate limit exceeded",
            "commits": [],
        }), 429
    except GitHubAPIError as exc:
        return jsonify({
            "ok": False,
            "error": str(exc),
            "commits": [],
        }), 500
    except Exception as exc:
        return jsonify({
            "ok": False,
            "error": f"Lỗi không xác định: {exc}",
            "commits": [],
        }), 500


@_bp.get("/update/api/history")
@login_required
def api_history():
    """Get update history."""
    shared_dir = _shared_dir()

    try:
        limit = int(request.args.get("limit", 10))
        limit = max(1, min(limit, 50))  # Clamp between 1 and 50
    except (ValueError, TypeError):
        limit = 10

    try:
        history = get_history(shared_dir, limit=limit)
        return jsonify({
            "ok": True,
            "history": history,
            "total": len(history),
        })
    except Exception as exc:
        return jsonify({
            "ok": False,
            "error": f"Không thể đọc lịch sử: {exc}",
            "history": [],
        }), 500

