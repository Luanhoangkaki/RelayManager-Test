# -*- coding: utf-8 -*-
"""GitHub Release asset selection and checksum parsing.

Pure helpers (no Flask, no network) shared by the web panel and tests.

Release contract used by Relay Manager:
  * tag                       e.g. v8.9.10
  * tarball asset             relay-manager-8.9.10.tar.gz  (top-level project files)
  * checksum asset            relay-manager-8.9.10.tar.gz.sha256
                              (or SHA256SUMS / *.sha256 containing the hex digest)
  * drafts / prereleases      never offered
"""

from __future__ import annotations

import re

TARBALL_SUFFIX = ".tar.gz"
CHECKSUM_SUFFIX = ".sha256"
CHECKSUM_NAMES = ("sha256sums", "sha256sums.txt", "sha256sums.txt".upper())

_HEX64_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")


class ReleaseFormatError(ValueError):
    """The release does not follow the Relay Manager asset contract."""


def normalize_tag(tag: str) -> str:
    return str(tag or "").strip()


def preferred_tarball_name(tag: str) -> str:
    name = normalize_tag(tag)
    if name[:1] in ("v", "V"):
        name = name[1:]
    return "relay-manager-%s%s" % (name, TARBALL_SUFFIX)


def asset_download_url(asset: dict, token_present: bool) -> str:
    """Pick the URL to use.

    With a token (private repo) the API asset URL + Accept: application/octet-stream
    is the reliable path. Without a token use the public browser download URL.
    """
    if not isinstance(asset, dict):
        return ""
    state = asset.get("state")
    if state not in (None, "uploaded"):
        return ""
    if token_present and asset.get("url"):
        return str(asset.get("url"))
    return str(asset.get("browser_download_url") or "")


def _is_tarball_asset(asset: dict) -> bool:
    name = str(asset.get("name") or "").lower()
    return name.endswith(TARBALL_SUFFIX) and not name.endswith(CHECKSUM_SUFFIX)


def _is_checksum_asset(asset: dict) -> bool:
    name = str(asset.get("name") or "").lower()
    return (name.endswith(CHECKSUM_SUFFIX)
            or name in CHECKSUM_NAMES
            or name.endswith(".sha256sum"))


def select_release_assets(assets, tag: str, token_present: bool) -> dict:
    """Pick tarball + checksum assets from a GitHub release payload.

    Returns a dict with tarball_name/url/size and checksum_name/url.
    Raises ReleaseFormatError with an actionable message when anything is missing.
    """
    assets = [a for a in (assets or []) if isinstance(a, dict)]
    if not assets:
        raise ReleaseFormatError(
            "Release chưa có asset nào. Cần upload file .tar.gz và file .sha256."
        )

    preferred = preferred_tarball_name(tag)
    normalized = preferred[:-len(TARBALL_SUFFIX)].lower()
    tarballs = [a for a in assets if _is_tarball_asset(a)]
    tarball = next(
        (a for a in tarballs if str(a.get("name") or "") == preferred), None)
    if tarball is None:
        tarball = next(
            (a for a in tarballs
             if normalized in str(a.get("name") or "").lower()), None)
    if tarball is None and len(tarballs) == 1:
        tarball = tarballs[0]
    if tarball is None:
        raise ReleaseFormatError(
            "Không tìm thấy asset tên '%s' (các asset hiện có: %s)."
            % (preferred, ", ".join(str(a.get("name") or "?") for a in assets[:8]))
        )

    tarball_name = str(tarball.get("name") or "")
    tarball_url = asset_download_url(tarball, token_present)
    if not tarball_url:
        raise ReleaseFormatError("Asset tarball không có URL tải hợp lệ.")

    checksum_name = tarball_name + CHECKSUM_SUFFIX
    checksums = [a for a in assets if _is_checksum_asset(a)]
    checksum = next(
        (a for a in checksums if str(a.get("name") or "") == checksum_name), None)
    if checksum is None:
        checksum = next(
            (a for a in checksums
             if str(a.get("name") or "").lower() in CHECKSUM_NAMES), None)
    if checksum is None and len(checksums) == 1:
        checksum = checksums[0]
    if checksum is None:
        raise ReleaseFormatError(
            "Release thiếu asset checksum '%s' (hoặc SHA256SUMS). "
            "Không cập nhật khi chưa có checksum." % checksum_name
        )

    checksum_url = asset_download_url(checksum, token_present)
    if not checksum_url:
        raise ReleaseFormatError("Asset checksum không có URL tải hợp lệ.")

    return {
        "tarball_name": tarball_name,
        "tarball_url": tarball_url,
        "tarball_size": int(tarball.get("size") or 0),
        "checksum_name": str(checksum.get("name") or ""),
        "checksum_url": checksum_url,
    }


def parse_checksum_text(text: str, filename: str = "") -> str:
    """Extract the SHA-256 hex digest from a checksum file.

    Prefers the line that mentions the tarball filename; otherwise uses the
    first 64-hex token. Returns lower-case hex. Raises ReleaseFormatError.
    """
    lines = str(text or "").splitlines()
    candidate_lines = []
    if filename:
        candidate_lines = [line for line in lines if filename in line]
    candidate_lines.extend(lines)
    for line in candidate_lines:
        match = _HEX64_RE.search(line)
        if match:
            return match.group(1).lower()
    raise ReleaseFormatError("File checksum không chứa SHA-256 hợp lệ.")
