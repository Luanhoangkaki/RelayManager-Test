# -*- coding: utf-8 -*-
"""GitHub Release API client for RelayManager.

Fetches stable releases, commit comparisons, and handles GitHub API errors.
No GitHub token required for public repositories.
"""

from __future__ import annotations

import json
import logging
import re
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

logger = logging.getLogger("relay-updater")

# GitHub API configuration
DEFAULT_OWNER = "Luanhoangkaki"
DEFAULT_REPO = "RelayManager"
GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_TIMEOUT = 10  # seconds
GITHUB_API_MAX_RETRIES = 3
GITHUB_API_RETRY_DELAY = 2  # seconds

# Only these tags can identify a stable RelayManager release.
_VERSION_TAG_RE = re.compile(r"^v?\d+(?:\.\d+){2,}$", re.IGNORECASE)


def is_stable_version_tag(tag: Any) -> bool:
    """Return True for a plain numeric release tag, e.g. v8.9.9.66."""
    return bool(_VERSION_TAG_RE.fullmatch(str(tag or "").strip()))

# Rate limit handling
RATE_LIMIT_REMAINING_HEADER = "x-ratelimit-remaining"
RATE_LIMIT_RESET_HEADER = "x-ratelimit-reset"


class GitHubAPIError(Exception):
    """GitHub API request failed."""
    pass


class GitHubRateLimitError(GitHubAPIError):
    """GitHub API rate limit exceeded."""
    pass


def _make_github_request(
    url: str,
    timeout: int = GITHUB_API_TIMEOUT,
    retries: int = GITHUB_API_MAX_RETRIES,
) -> dict[str, Any]:
    """Make GitHub API request with retry logic and rate limit handling.

    Args:
        url: Full GitHub API URL
        timeout: Request timeout in seconds
        retries: Number of retry attempts on failure

    Returns:
        Parsed JSON response as dict

    Raises:
        GitHubRateLimitError: Rate limit exceeded
        GitHubAPIError: API request failed after retries
    """
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "RelayManager-Updater/1.0",
    }

    last_error = None
    for attempt in range(retries):
        try:
            request = Request(url, headers=headers)
            with urlopen(request, timeout=timeout) as response:
                # Check rate limit headers
                remaining = response.headers.get(RATE_LIMIT_REMAINING_HEADER)
                if remaining and int(remaining) < 5:
                    reset_time = response.headers.get(RATE_LIMIT_RESET_HEADER)
                    logger.warning(
                        "GitHub API rate limit low: %s remaining (resets at %s)",
                        remaining, reset_time
                    )

                data = response.read()
                return json.loads(data)

        except HTTPError as exc:
            if exc.code == 403:
                # Check if it's rate limit error
                try:
                    error_data = json.loads(exc.read())
                    if "rate limit" in error_data.get("message", "").lower():
                        raise GitHubRateLimitError(
                            "GitHub API rate limit exceeded. Try again later."
                        )
                except (json.JSONDecodeError, ValueError):
                    pass

            last_error = GitHubAPIError(
                f"GitHub API HTTP {exc.code}: {exc.reason}"
            )
            logger.warning("GitHub API request failed (attempt %d/%d): %s",
                         attempt + 1, retries, last_error)

        except URLError as exc:
            last_error = GitHubAPIError(f"Network error: {exc.reason}")
            logger.warning("GitHub API network error (attempt %d/%d): %s",
                         attempt + 1, retries, exc.reason)

        except Exception as exc:
            last_error = GitHubAPIError(f"Unexpected error: {exc}")
            logger.error("GitHub API unexpected error: %s", exc, exc_info=True)
            break  # Don't retry on unexpected errors

        # Retry with exponential backoff
        if attempt < retries - 1:
            delay = GITHUB_API_RETRY_DELAY * (2 ** attempt)
            logger.debug("Retrying in %ds...", delay)
            time.sleep(delay)

    raise last_error or GitHubAPIError("GitHub API request failed")


def get_latest_stable_release(
    owner: str = DEFAULT_OWNER,
    repo: str = DEFAULT_REPO,
) -> dict[str, Any] | None:
    """Fetch latest stable release from GitHub.

    Only returns stable releases (not draft, not prerelease).

    Args:
        owner: GitHub repository owner
        repo: GitHub repository name

    Returns:
        Release data dict with keys: tag_name, name, published_at, body,
        html_url, target_commitish, assets. Returns None if no stable release.

    Raises:
        GitHubAPIError: API request failed
    """
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/releases"

    try:
        releases = _make_github_request(url)

        if not isinstance(releases, list):
            logger.error("GitHub releases API returned non-list: %s", type(releases))
            return None

        # A stable release must also have a valid numeric version tag.  This
        # excludes test/bootstrap/beta/alpha/rc tags even when GitHub marks
        # them as neither draft nor prerelease.
        stable_releases = [
            r for r in releases
            if isinstance(r, dict)
            and not r.get("draft", False)
            and not r.get("prerelease", False)
            and is_stable_version_tag(r.get("tag_name"))
        ]

        if not stable_releases:
            logger.info("No stable releases found in %s/%s", owner, repo)
            return None

        # Return the first (latest) stable release
        latest = stable_releases[0]
        logger.info("Latest stable release: %s (%s)",
                   latest.get("tag_name"), latest.get("published_at"))
        return latest

    except GitHubAPIError as exc:
        logger.error("Failed to fetch releases: %s", exc)
        raise


def get_commit_comparison(
    base_commit: str,
    head_commit: str,
    owner: str = DEFAULT_OWNER,
    repo: str = DEFAULT_REPO,
) -> list[dict[str, Any]]:
    """Compare two commits and return commit list from base to head.

    Args:
        base_commit: Base commit SHA
        head_commit: Head commit SHA (newer)
        owner: GitHub repository owner
        repo: GitHub repository name

    Returns:
        List of commit dicts, each with keys: sha, commit (message, author),
        html_url. Empty list if no commits between base and head.

    Raises:
        GitHubAPIError: API request failed
    """
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/compare/{base_commit}...{head_commit}"

    try:
        data = _make_github_request(url)

        if not isinstance(data, dict):
            logger.error("GitHub compare API returned non-dict: %s", type(data))
            return []

        commits = data.get("commits", [])
        if not isinstance(commits, list):
            logger.error("GitHub compare API commits field is not a list")
            return []

        logger.info("Found %d commits between %s...%s",
                   len(commits), base_commit[:7], head_commit[:7])
        return commits

    except GitHubAPIError as exc:
        logger.error("Failed to compare commits: %s", exc)
        raise


def get_release_by_tag(
    tag: str,
    owner: str = DEFAULT_OWNER,
    repo: str = DEFAULT_REPO,
) -> dict[str, Any] | None:
    """Fetch release by tag name.

    Args:
        tag: Release tag name (e.g., "v1.0.0")
        owner: GitHub repository owner
        repo: GitHub repository name

    Returns:
        Release data dict, or None if not found.

    Raises:
        GitHubAPIError: API request failed (except 404)
    """
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/releases/tags/{tag}"

    try:
        return _make_github_request(url)

    except GitHubAPIError as exc:
        if "404" in str(exc):
            logger.info("Release not found for tag %s", tag)
            return None
        raise
