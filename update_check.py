"""Release version helpers and GitHub update checks for ``umadump``.

The update check is intentionally best-effort:

- it uses a short network timeout,
- treats GitHub/API failures as non-fatal,
- compares the embedded local version string against published GitHub release tags,
- and logs a newer release as a warning that carries it, so frontends can alert on it.

Automatic in-place updates are not implemented here because ``umadump`` may be run
either from source or as a bundled executable, which implies different upgrade flows.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from http.client import HTTPException
from itertools import zip_longest
from typing import Optional
from urllib.request import Request, urlopen

from logger import logger

CURRENT_VERSION = "2.14.0"
GITHUB_REPOSITORY = "Werseter/umadump"
RELEASES_API_URL = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/releases?per_page=20"
HTTP_USER_AGENT = f"umadump/{CURRENT_VERSION} (+https://github.com/{GITHUB_REPOSITORY})"
DEFAULT_TIMEOUT_SECONDS = 2.5

_VERSION_RE = re.compile(
        r"^v?(?P<release>\d+(?:\.\d+)*)(?:-(?P<prerelease>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$",
        re.IGNORECASE,
)


class UpdateCheckError(RuntimeError):
    """The published GitHub releases could not be read."""


@dataclass(frozen=True)
class ReleaseInfo:
    """Normalized GitHub release metadata used by update notification logic."""

    tag_name: str
    html_url: str
    prerelease: bool


@dataclass(frozen=True)
class UpdateCheckResult:
    """Describes a newer release discovered for the current local build."""

    current_version: str
    latest_version: str
    release_page_url: str


@dataclass(frozen=True)
class ParsedVersion:
    """Comparable SemVer-like version data extracted from a tag string."""

    release_parts: tuple[int, ...]
    prerelease_parts: tuple[str, ...]

    @property
    def is_prerelease(self) -> bool:
        return bool(self.prerelease_parts)


def _parse_version(version: str) -> Optional[ParsedVersion]:
    """Parse a small subset of SemVer-like Git tags used by GitHub releases.

    Returns ``ParsedVersion`` or ``None`` when the value cannot be compared safely.
    """

    normalized = version.strip()
    match = _VERSION_RE.fullmatch(normalized)
    if not match:
        return None

    release_parts = tuple(int(part) for part in match.group("release").split("."))
    prerelease = match.group("prerelease")
    prerelease_parts = tuple(part.lower() for part in prerelease.split(".")) if prerelease else ()
    return ParsedVersion(release_parts=release_parts, prerelease_parts=prerelease_parts)


def _compare_identifiers(left: str, right: str) -> int:
    """Compare two prerelease identifiers using SemVer precedence rules."""

    left_is_numeric = left.isdigit()
    right_is_numeric = right.isdigit()
    if left_is_numeric and right_is_numeric:
        left_value = int(left)
        right_value = int(right)
        return (left_value > right_value) - (left_value < right_value)
    if left_is_numeric != right_is_numeric:
        return -1 if left_is_numeric else 1
    return (left > right) - (left < right)


def compare_versions(candidate_version: str, current_version: str) -> int:
    """Compare two SemVer-like version strings.

    Returns ``1`` when ``candidate_version`` is newer, ``-1`` when it is older,
    and ``0`` when equal or when either version cannot be compared safely.
    """

    candidate = _parse_version(candidate_version)
    current = _parse_version(current_version)
    if candidate is None or current is None:
        return 0

    width = max(len(candidate.release_parts), len(current.release_parts))
    padded_candidate = candidate.release_parts + (0,) * (width - len(candidate.release_parts))
    padded_current = current.release_parts + (0,) * (width - len(current.release_parts))
    if padded_candidate != padded_current:
        return (padded_candidate > padded_current) - (padded_candidate < padded_current)

    if candidate.is_prerelease != current.is_prerelease:
        return -1 if candidate.is_prerelease else 1

    for left, right in zip_longest(candidate.prerelease_parts, current.prerelease_parts, fillvalue=None):
        if left is None:
            return -1
        if right is None:
            return 1
        part_result = _compare_identifiers(left, right)
        if part_result:
            return part_result
    return 0


def is_newer_version(candidate_version: str, current_version: str) -> bool:
    """Return whether ``candidate_version`` is newer than ``current_version``."""

    return compare_versions(candidate_version, current_version) > 0


def _release_info_from_payload(payload: dict[str, object]) -> Optional[ReleaseInfo]:
    """Parse a single GitHub release object into ``ReleaseInfo``."""

    if payload.get("draft") is True:
        return None

    tag_name = payload.get("tag_name")
    html_url = payload.get("html_url")
    prerelease = payload.get("prerelease")
    if not isinstance(tag_name, str) or not isinstance(html_url, str) or not isinstance(prerelease, bool):
        return None

    return ReleaseInfo(tag_name=tag_name, html_url=html_url, prerelease=prerelease)


def fetch_available_releases(timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS) -> tuple[ReleaseInfo, ...]:
    """Fetch published GitHub releases, including prereleases; raise ``UpdateCheckError`` when they are unreadable."""

    request = Request(
            RELEASES_API_URL,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": HTTP_USER_AGENT,
            },
    )
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (OSError, HTTPException, ValueError) as error:
        raise UpdateCheckError(str(error)) from error

    if not isinstance(payload, list):
        raise UpdateCheckError("the releases API did not return a list")

    releases: list[ReleaseInfo] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        release = _release_info_from_payload(item)
        if release is not None:
            releases.append(release)
    return tuple(releases)


def _allow_prerelease_updates(current_version: str) -> bool:
    """Return whether the current build should consider prerelease GitHub releases."""

    parsed = _parse_version(current_version)
    return parsed is not None and parsed.is_prerelease


def select_newer_release(current_version: str, releases: tuple[ReleaseInfo, ...]) -> Optional[ReleaseInfo]:
    """Pick the newest applicable release for the current build channel.

    Stable builds only consider stable releases. Prerelease builds consider both
    newer prereleases and newer stable releases.
    """

    allow_prereleases = _allow_prerelease_updates(current_version)
    newest: Optional[ReleaseInfo] = None
    for release in releases:
        if release.prerelease and not allow_prereleases:
            continue
        if not is_newer_version(release.tag_name, current_version):
            continue
        if newest is None or compare_versions(release.tag_name, newest.tag_name) > 0:
            newest = release
    return newest


def fetch_latest_release(current_version: str = CURRENT_VERSION,
                         timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS) -> Optional[ReleaseInfo]:
    """Fetch the newest applicable GitHub release for the current build version."""

    return select_newer_release(current_version, fetch_available_releases(timeout_seconds=timeout_seconds))


def check_for_updates(current_version: str = CURRENT_VERSION) -> Optional[UpdateCheckResult]:
    """Compare the embedded version string against applicable GitHub releases."""

    release = fetch_latest_release(current_version=current_version)
    if release is None:
        return None

    return UpdateCheckResult(
            current_version=current_version,
            latest_version=release.tag_name,
            release_page_url=release.html_url,
    )


def notify_if_update_available(current_version: str = CURRENT_VERSION) -> None:
    """Log the update check's outcome. A newer release is a warning whose record carries it as ``update``."""

    try:
        update = check_for_updates(current_version=current_version)
    except UpdateCheckError as error:
        logger.info("Update check failed: %s", error)
        return
    if update is None:
        logger.info("Update check: %s is the newest release", current_version)
        return

    logger.warning("Update available: %s (running %s); release page %s", update.latest_version,
                   update.current_version, update.release_page_url, extra={"update": update})
