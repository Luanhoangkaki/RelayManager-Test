# -*- coding: utf-8 -*-
"""Relay Updater Daemon

Independent process that watches for update requests from Flask app.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

# Local imports
from dataclasses import asdict, is_dataclass

from updater.deploy import (
    UpdateRequest,
    execute_update,
    recover_transaction,
    verify_environment,
)
from updater.version import parse_version
from updater.history import add_history_entry

logger = logging.getLogger("relay-updater")

DEFAULT_APP_DIR = "/opt/relay-manager"
RESTART_COMMAND = "sudo systemctl restart relay-manager.service"
HEARTBEAT_FILENAME = "updater-heartbeat.json"
DAEMON_STATE_FILENAME = "update-state.json"
HEARTBEAT_INTERVAL = 5


def _json_default(value):
    if is_dataclass(value):
        return asdict(value)
    return str(value)


def _fsync_dir(directory: Path, strict: bool = False):
    """fsync a directory so a rename/unlink inside it survives power loss.

    POSIX only; Windows cannot open directories with os.open (no-op there).
    When strict=True, raises on failure. When strict=False, logs and continues.
    """
    if os.name != "posix":
        return
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
    except OSError as exc:
        if strict:
            raise
        return
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if strict:
            raise
    finally:
        os.close(dir_fd)


def _write_json_atomic(path: Path, data: dict, strict: bool = False):
    """Durable atomic write: temp file -> flush+fsync -> rename -> fsync dir.

    When strict=True, fsync failures raise (critical writes).
    When strict=False, continues despite fsync warnings (state/heartbeat).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name("%s.%d.tmp" % (path.name, os.getpid()))
    fd = os.open(temp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False, default=_json_default)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        _fsync_dir(path.parent, strict=strict)
    except Exception:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


class UpdaterDaemon:
    """Long-running daemon that processes update requests."""

    def __init__(self, config_dir: str, shared_dir: str, app_dir: str | None = None):
        self.config_dir = Path(config_dir)
        self.shared_dir = Path(shared_dir)
        self.app_dir = Path(app_dir or os.getenv("RELAY_APP_DIR") or DEFAULT_APP_DIR)
        self.queue_file = self.shared_dir / "update-queue.json"
        self.lock_file = self.shared_dir / "updater.lock"
        self.heartbeat_file = self.shared_dir / HEARTBEAT_FILENAME
        self.state_file = self.shared_dir / DAEMON_STATE_FILENAME
        self.running = True
        self.lock_fd = None
        self._last_heartbeat = 0.0

    def acquire_daemon_lock(self) -> bool:
        """Acquire exclusive lock (one daemon instance only)."""
        try:
            self.lock_fd = open(self.lock_file, "w")
            fcntl.flock(self.lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.lock_fd.write(str(os.getpid()))
            self.lock_fd.flush()
            return True
        except (IOError, OSError) as e:
            logger.error(f"Cannot acquire daemon lock: {e}")
            if self.lock_fd:
                self.lock_fd.close()
                self.lock_fd = None
            return False

    def release_daemon_lock(self):
        """Release daemon lock."""
        if self.lock_fd:
            try:
                fcntl.flock(self.lock_fd.fileno(), fcntl.LOCK_UN)
                self.lock_fd.close()
            except Exception:
                pass
            finally:
                self.lock_fd = None

    def read_queue(self) -> UpdateRequest | None:
        """Read and validate the pending update request.

        A request that cannot be executed (corrupt JSON, failed validation,
        unknown current version) is rejected ONCE: recorded in the state file
        and removed from the queue, so it is not re-logged on every poll.
        """
        if not self.queue_file.exists():
            return None

        try:
            with open(self.queue_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, ValueError, OSError) as e:
            self._reject_request(f"Invalid queue file: {e}")
            return None

        if not isinstance(data, dict):
            self._reject_request("Queue file is not a JSON object")
            return None

        # Fail closed: never run the downgrade check against a guessed version.
        try:
            current_version = self._get_current_version()
        except RuntimeError as e:
            self._reject_request(str(e), data)
            return None

        # SECURITY: Validate request (downgrade, replay, URL checks, version transition)
        from updater.queue import validate_queue_request
        is_valid, error = validate_queue_request(data, current_version, str(self.shared_dir))
        if not is_valid:
            self._reject_request(f"Queue request validation failed: {error}", data)
            return None

        # Build UpdateRequest with fixed restart command (security)
        return UpdateRequest(
            target_version=data["target_version"],
            download_url=data["asset_url"],  # Queue contract field is "asset_url"
            mode=data["mode"],
            restart_command=RESTART_COMMAND,  # FIXED, never from the queue
            auth_header=None,  # Never read from queue
            checksum=data.get("checksum"),
            asset_name=str(data.get("asset_name") or ""),
        )

    def _reject_request(self, message: str, data: dict | None = None):
        """Record a rejected request and drop it from the queue."""
        logger.error(message)
        target = ""
        if isinstance(data, dict):
            target = str(data.get("target_version") or "")[:64]
        self.write_state({
            "status": "rejected",
            "target_version": target,
            "message": message[:500],
        })
        self.clear_queue()

    def _get_current_version(self) -> str:
        """Read the deployed version. Raises RuntimeError if unknown (fail closed)."""
        version_file = self.app_dir / "VERSION"
        try:
            value = version_file.read_text(encoding="utf-8").strip()
        except OSError as e:
            raise RuntimeError(
                f"Cannot read current version from {version_file}: {e}") from None
        if not parse_version(value):
            raise RuntimeError(
                f"Unparseable current version {value!r} in {version_file}")
        return value

    def clear_queue(self):
        """Remove processed request from queue."""
        try:
            if self.queue_file.exists():
                self.queue_file.unlink()
        except OSError as e:
            logger.error(f"Cannot clear queue: {e}")

    def write_state(self, data: dict):
        """Write daemon state atomically (dataclasses serialised as dicts)."""
        try:
            _write_json_atomic(self.state_file, {
                "timestamp": int(time.time()),
                **data,
            })
        except Exception as e:
            logger.warning(f"Cannot write state: {e}")

    def write_heartbeat(self, status: str = "idle", force: bool = False):
        """Publish liveness for the panel: pid, status, unix timestamp.

        While an update runs the loop is blocked, so the panel must accept an
        older timestamp when status == "updating".
        """
        now = time.time()
        if not force and now - self._last_heartbeat < HEARTBEAT_INTERVAL:
            return
        self._last_heartbeat = now
        try:
            _write_json_atomic(self.heartbeat_file, {
                "pid": os.getpid(),
                "status": status,
                "timestamp": int(now),
            })
        except OSError as e:
            logger.warning(f"Cannot write heartbeat: {e}")

    def handle_signal(self, signum, frame):
        """Handle shutdown signals gracefully."""
        logger.info(f"Received signal {signum}, shutting down...")
        self.running = False

    def recover_pending_transaction(self):
        """Finish/undo an update interrupted by a crash, before serving requests.

        Failures are recorded in the state file; the journal stays in place so
        execute_update keeps refusing new updates (fail closed).
        """
        self.write_heartbeat("recovering", force=True)
        try:
            result = recover_transaction(
                shared_dir=str(self.shared_dir),
                app_dir=self.app_dir,
                restart_command=RESTART_COMMAND,  # FIXED, never from the journal
            )
        except Exception as exc:
            logger.exception("Transaction recovery crashed: %s", exc)
            self.write_state({
                "status": "failed",
                "recovery": True,
                "message": ("Recovery lỗi: %s" % exc)[:500],
            })
            # The interrupted request must not be replayed automatically.
            self.clear_queue()
            return

        if result is None:
            return

        # A journal existed: the queued request (if any) is the one that was
        # interrupted. Drop it so it is not re-run blindly after recovery.
        self.clear_queue()
        if result.ok:
            logger.info("Recovery: %s", result.message)
            self.write_state({"status": "success", "recovery": True,
                              "result": result})
        else:
            logger.error("Recovery: %s (rollback_ok=%s %s)", result.message,
                         result.rollback_ok, result.rollback_message)
            self.write_state({"status": "failed", "recovery": True,
                              "result": result})

    def run(self):
        """Main daemon loop."""
        logger.info("Relay Updater Daemon starting...")

        # Acquire exclusive lock
        if not self.acquire_daemon_lock():
            logger.error("Another updater instance is running. Exiting.")
            return 1

        # Setup signal handlers
        signal.signal(signal.SIGTERM, self.handle_signal)
        signal.signal(signal.SIGINT, self.handle_signal)

        try:
            self.recover_pending_transaction()

            logger.info("Daemon running, watching for update requests...")
            self.write_heartbeat("idle", force=True)

            while self.running:
                self.write_heartbeat("idle")
                request = self.read_queue()

                if request:
                    logger.info(f"Update request received: {request.target_version}")
                    self.write_heartbeat("updating", force=True)
                    self.write_state({
                        "status": "running",
                        "target_version": request.target_version,
                    })

                    started_at = int(time.time())
                    result = None

                    try:
                        result = execute_update(
                            request=request,
                            config_dir=str(self.config_dir),
                            shared_dir=str(self.shared_dir),
                            app_dir=self.app_dir,
                        )

                        if result.ok:
                            logger.info("Update completed successfully")
                            self.write_state({"status": "success", "result": result})

                            # Record successful update in history
                            add_history_entry(
                                shared_dir=str(self.shared_dir),
                                source_version=result.old_version or "unknown",
                                target_version=result.new_version,
                                commit_sha=getattr(request, 'commit_sha', '')[:40],
                                started_at=started_at,
                                ended_at=int(time.time()),
                                result="success",
                                error_message="",
                                rollback_result="",
                                final_version=result.new_version,
                                backup_path=result.backup_path,
                            )
                        else:
                            logger.error(f"Update failed: {result.message}")
                            self.write_state({"status": "failed", "result": result})

                            # Record failed update in history
                            rollback_result_str = ""
                            if result.rollback_ok is True:
                                rollback_result_str = "rollback_success"
                            elif result.rollback_ok is False:
                                rollback_result_str = "rollback_failed"

                            add_history_entry(
                                shared_dir=str(self.shared_dir),
                                source_version=result.old_version or "unknown",
                                target_version=result.new_version,
                                commit_sha=getattr(request, 'commit_sha', '')[:40],
                                started_at=started_at,
                                ended_at=int(time.time()),
                                result="rollback_success" if result.rollback_ok else "failed",
                                error_message=result.message[:500],
                                rollback_result=rollback_result_str,
                                final_version=result.old_version if result.rollback_ok else result.new_version,
                                backup_path=result.backup_path,
                            )
                    except Exception as e:
                        logger.exception(f"Update execution failed: {e}")
                        self.write_state({
                            "status": "failed",
                            "target_version": request.target_version,
                            "message": str(e)[:500],
                        })

                        # Record exception in history
                        add_history_entry(
                            shared_dir=str(self.shared_dir),
                            source_version="unknown",
                            target_version=str(request.target_version),
                            commit_sha=getattr(request, 'commit_sha', '')[:40],
                            started_at=started_at,
                            ended_at=int(time.time()),
                            result="failed",
                            error_message=str(e)[:500],
                            rollback_result="",
                            final_version="unknown",
                            backup_path="",
                        )
                    finally:
                        self.clear_queue()
                        self.write_heartbeat("idle", force=True)

                # Poll every 2 seconds
                time.sleep(2)

        finally:
            self.release_daemon_lock()
            logger.info("Daemon stopped")

        return 0


def main():
    """Entry point for relay-updater daemon."""
    import argparse

    parser = argparse.ArgumentParser(description="Relay Manager Update Daemon")
    parser.add_argument("--config-dir", required=True, help="Config directory")
    parser.add_argument("--shared-dir", required=True, help="Shared runtime directory")
    parser.add_argument("--app-dir", default=None,
                        help="Application directory (default: $RELAY_APP_DIR or /opt/relay-manager)")
    parser.add_argument("--log-level", default="INFO", help="Logging level")

    args = parser.parse_args()

    # Setup logging
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper()),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(sys.stdout),
        ]
    )

    # Verify environment before starting
    try:
        verify_environment()
    except Exception as e:
        logger.critical(f"Environment verification failed: {e}")
        return 1

    daemon = UpdaterDaemon(
        config_dir=args.config_dir,
        shared_dir=args.shared_dir,
        app_dir=args.app_dir,
    )

    return daemon.run()


if __name__ == "__main__":
    sys.exit(main())
