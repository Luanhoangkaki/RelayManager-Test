# -*- coding: utf-8 -*-
"""Version transition mechanism for RelayManager.

Handles one-time transition from v8.9.9.65 to v1.0.2 versioning scheme.
Preserves downgrade protection while allowing authorized transition.
Authorization binds to exact versions, baseline, commit SHA, and checksum.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import NamedTuple

from updater.version import parse_version

logger = logging.getLogger("relay-updater")

# Version transition baseline
LEGACY_BASELINE = "v8.9.9.65"
AUTHORIZED_TARGET_VERSION = "v1.0.2"  # Specific authorized transition target

# Transition authorization file (created by admin, not by updater)
TRANSITION_AUTH_FILENAME = "version-transition-authorized.json"

# 2026-11-24: the v1.0.2 re-versioning plan was CANCELLED. RelayManager stays
# on the v8.9.9.x line (v8.9.9.65 -> .66 -> .67 ...). The cross-scheme
# exception is disabled; the code below is kept for audit history only.
# Even an authorization file with valid checksum/commit binding is ignored.
TRANSITION_ENABLED = False


class TransitionResult(NamedTuple):
    """Result of version transition check."""
    allowed: bool
    reason: str
    is_transition: bool  # True if this is the actual transition update


def _is_legacy_version(version: str) -> bool:
    """Check if version is in legacy v8.x.x.x scheme."""
    parsed = parse_version(version)
    if not parsed:
        return False
    # Legacy versions start with 8
    return len(parsed) >= 1 and parsed[0] == 8


def _is_new_scheme_version(version: str) -> bool:
    """Check if version is in new v1.x.x scheme."""
    parsed = parse_version(version)
    if not parsed:
        return False
    # New scheme starts with 1
    return len(parsed) >= 1 and parsed[0] == 1


def _read_authorization_file(auth_file: Path) -> dict | None:
    """Read and parse authorization JSON file.

    Returns parsed dict if valid, None otherwise.
    """
    if not auth_file.exists():
        return None

    try:
        content = auth_file.read_text(encoding="utf-8")
        data = json.loads(content)
        if not isinstance(data, dict):
            logger.warning("Authorization file is not a JSON object")
            return None
        return data
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        logger.warning("Cannot read authorization file: %s", exc)
        return None


def _validate_authorization_metadata(
    auth_data: dict,
    current_version: str,
    target_version: str,
    checksum: str = "",
    commit_sha: str = "",
) -> tuple[bool, str]:
    """Validate authorization metadata against actual update request.

    Authorization must bind to:
    - Exact source version (v8.9.9.65)
    - Exact target version (v1.0.2)
    - Baseline verification
    - Package checksum (REQUIRED)
    - Commit SHA (REQUIRED)

    Returns (is_valid, error_message).
    """
    # Check source version binding
    authorized_source = auth_data.get("source_version", "").strip()
    if authorized_source != LEGACY_BASELINE:
        return False, (f"Authorization source_version must be {LEGACY_BASELINE}, "
                      f"got {authorized_source}")

    if current_version != authorized_source:
        return False, (f"Current version {current_version} does not match "
                      f"authorized source {authorized_source}")

    # Check target version binding (exact v1.0.2 only)
    authorized_target = auth_data.get("target_version", "").strip()
    if authorized_target != AUTHORIZED_TARGET_VERSION:
        return False, (f"Authorization target_version must be {AUTHORIZED_TARGET_VERSION}, "
                      f"got {authorized_target}")

    if target_version != authorized_target:
        return False, (f"Target version {target_version} does not match "
                      f"authorized target {authorized_target}")

    # Check baseline verification
    baseline = auth_data.get("baseline", "").strip()
    if baseline != LEGACY_BASELINE:
        return False, (f"Authorization baseline must be {LEGACY_BASELINE}, "
                      f"got {baseline}")

    # Check package checksum (REQUIRED)
    authorized_checksum = auth_data.get("checksum", "").strip().lower()
    if not authorized_checksum:
        return False, "Authorization missing required field: checksum"

    if not checksum:
        return False, "Update request missing checksum for verification"

    if checksum.lower() != authorized_checksum:
        return False, (f"Package checksum mismatch: request has {checksum[:16]}..., "
                      f"authorization requires {authorized_checksum[:16]}...")

    # Check commit SHA (REQUIRED)
    authorized_commit = auth_data.get("commit_sha", "").strip()
    if not authorized_commit:
        return False, "Authorization missing required field: commit_sha"

    if not commit_sha:
        return False, "Update request missing commit_sha for verification"

    if commit_sha.lower() != authorized_commit.lower():
        return False, (f"Commit SHA mismatch: request has {commit_sha[:12]}..., "
                      f"authorization requires {authorized_commit[:12]}...")

    logger.info("Authorization validated: %s -> %s (commit: %s, checksum: %s)",
               current_version, target_version,
               authorized_commit[:12], authorized_checksum[:16])

    return True, ""


def check_version_transition(
    current_version: str,
    target_version: str,
    shared_dir: Path | str,
    checksum: str = "",
    commit_sha: str = "",
) -> TransitionResult:
    """Check if version update requires transition authorization.

    Args:
        current_version: Currently installed version
        target_version: Target version to update to
        shared_dir: Shared directory containing authorization file
        checksum: Package checksum for binding verification (required for transition)
        commit_sha: Commit SHA for binding verification (required for transition)

    Returns:
        TransitionResult with allowed status and reason

    Transition rules:
    1. Legacy (v8.x) -> Legacy (v8.x): normal version comparison
    2. New (v1.x) -> New (v1.x): normal version comparison
    3. Legacy (v8.9.9.65) -> New (v1.0.2): requires authorization with metadata binding
    4. Any other cross-scheme transition: rejected

    Authorization must bind to exact source v8.9.9.65, target v1.0.2, baseline, checksum, and commit SHA.
    """
    shared_path = Path(shared_dir)
    auth_file = shared_path / TRANSITION_AUTH_FILENAME

    current_is_legacy = _is_legacy_version(current_version)
    current_is_new = _is_new_scheme_version(current_version)
    target_is_legacy = _is_legacy_version(target_version)
    target_is_new = _is_new_scheme_version(target_version)

    # Case 1: Legacy -> Legacy (normal update within legacy scheme)
    if current_is_legacy and target_is_legacy:
        return TransitionResult(
            allowed=True,
            reason="Normal version update (legacy scheme)",
            is_transition=False,
        )

    # Case 2: New -> New (normal update within new scheme)
    if current_is_new and target_is_new:
        return TransitionResult(
            allowed=True,
            reason="Normal version update (new scheme)",
            is_transition=False,
        )

    # Case 3: Neither legacy nor new scheme - allow normal comparison
    if not current_is_legacy and not current_is_new and not target_is_legacy and not target_is_new:
        return TransitionResult(
            allowed=True,
            reason="Normal version update (outside transition schemes)",
            is_transition=False,
        )

    # Case 4: One side in legacy/new scheme, other side outside both schemes
    if (current_is_legacy or current_is_new) and not target_is_legacy and not target_is_new:
        return TransitionResult(
            allowed=True,
            reason="Normal version update (target outside transition schemes)",
            is_transition=False,
        )
    if (target_is_legacy or target_is_new) and not current_is_legacy and not current_is_new:
        return TransitionResult(
            allowed=True,
            reason="Normal version update (current outside transition schemes)",
            is_transition=False,
        )

    # Case 5: Cross-scheme transition detection (v8.x <-> v1.x)

    # Case 5a: Legacy -> New scheme transition
    if current_is_legacy and target_is_new:
        if not TRANSITION_ENABLED:
            return TransitionResult(
                allowed=False,
                reason=("Version transition %s -> %s is disabled: "
                        "RelayManager stays on the v8.9.9.x version line"
                        % (current_version, target_version)),
                is_transition=False,
            )
        # Verify exact baseline match
        if current_version != LEGACY_BASELINE:
            return TransitionResult(
                allowed=False,
                reason=f"Transition only allowed from {LEGACY_BASELINE}, "
                       f"current is {current_version}",
                is_transition=True,
            )

        # Verify target is exact authorized version (not range)
        if target_version != AUTHORIZED_TARGET_VERSION:
            return TransitionResult(
                allowed=False,
                reason=f"Transition only allowed to {AUTHORIZED_TARGET_VERSION}, "
                       f"got {target_version}",
                is_transition=True,
            )

        # Read and validate authorization file with metadata binding
        auth_data = _read_authorization_file(auth_file)
        if auth_data is None:
            return TransitionResult(
                allowed=False,
                reason=f"Version transition requires authorization file: "
                       f"{TRANSITION_AUTH_FILENAME}",
                is_transition=True,
            )

        # Validate authorization metadata (source, target, baseline, checksum, commit SHA binding)
        is_valid, error = _validate_authorization_metadata(
            auth_data, current_version, target_version, checksum, commit_sha
        )
        if not is_valid:
            return TransitionResult(
                allowed=False,
                reason=f"Authorization validation failed: {error}",
                is_transition=True,
            )

        logger.info("Version transition authorized: %s -> %s (commit: %s, checksum: %s)",
                   current_version, target_version,
                   commit_sha[:12] if commit_sha else "none",
                   checksum[:16] if checksum else "none")
        return TransitionResult(
            allowed=True,
            reason=f"Authorized transition from {current_version} to {target_version}",
            is_transition=True,
        )

    # Case 5b: New -> Legacy (reverse transition) - never allowed
    return TransitionResult(
        allowed=False,
        reason="Cannot transition from new scheme back to legacy scheme",
        is_transition=True,
    )


def clear_transition_flag(shared_dir: Path | str) -> None:
    """Clear transition authorization file after successful transition.

    This prevents accidental re-use of the authorization.
    Should be called only after successful deployment of transition update.
    """
    shared_path = Path(shared_dir)
    auth_file = shared_path / TRANSITION_AUTH_FILENAME

    if auth_file.exists():
        try:
            auth_file.unlink()
            logger.info("Cleared transition authorization file")
        except OSError as exc:
            logger.warning("Failed to clear transition authorization: %s", exc)

