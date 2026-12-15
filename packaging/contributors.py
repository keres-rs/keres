#!/usr/bin/env python3
"""Collect GitHub contributors between two release tags.

The release workflow calls this before generating release notes. It asks the
GitHub compare API for the commits in `v<previous>...v<release>`, keeps authors
that map to a GitHub account, falls back to the commit author's name when no
login is available, and removes bots and duplicates.

The collector is advisory. If GitHub is unavailable, the workflow continues and
`release_notes.py` omits the contributors section rather than blocking an
otherwise healthy release.

Usage:

    python3 packaging/contributors.py --version 0.9.0 --output contributors.json

The previous tag is read from `CHANGELOG.md`. Pass `--from` to override it.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import release_notes

API_ROOT = "https://api.github.com"
_API_VERSION = "2022-11-28"
_GITHUB_LOGIN = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?"
)
_BOT_LOGINS = {
    "codecov",
    "dependabot",
    "github-actions",
    "keres-release-bot",
    "mergify",
    "renovate",
}


def is_bot(value: str) -> bool:
    """Return true for bot accounts and service identities."""

    value = value.strip().lstrip("@").casefold()
    normalized = re.sub(r"\s+", "-", value)
    return (
        normalized in _BOT_LOGINS
        or normalized.endswith("[bot]")
        or normalized.endswith("-bot")
    )


def _contributor_for(commit: object) -> dict[str, str] | None:
    if not isinstance(commit, dict):
        return None

    author = commit.get("author")
    login = author.get("login") if isinstance(author, dict) else None
    if isinstance(login, str):
        login = login.strip().lstrip("@").casefold()
        if is_bot(login):
            return None
        if _GITHUB_LOGIN.fullmatch(login):
            return {"login": login}

    details = commit.get("commit")
    author_details = details.get("author") if isinstance(details, dict) else None
    name = author_details.get("name") if isinstance(author_details, dict) else None
    if isinstance(name, str) and name.strip() and not is_bot(name):
        return {"name": name.strip()}

    return None


def collect_contributors(payload: object) -> list[dict[str, str]]:
    """Return unique, sorted contributors from a GitHub compare response."""

    commits = payload.get("commits") if isinstance(payload, dict) else None
    if not isinstance(commits, list):
        return []

    contributors: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for commit in commits:
        contributor = _contributor_for(commit)
        if contributor is None:
            continue

        if "login" in contributor:
            key = ("login", contributor["login"].casefold())
        else:
            key = ("name", contributor["name"].casefold())
        if key in seen:
            continue
        seen.add(key)
        contributors.append(contributor)

    contributors.sort(
        key=lambda contributor: (
            contributor.get("login") or contributor.get("name", "")
        ).casefold()
    )
    return contributors


def compare_url(repository: str, from_ref: str, to_ref: str) -> str:
    """Build the compare API URL, quoting tag names safely."""

    repo = urllib.parse.quote(repository, safe="/")
    left = urllib.parse.quote(from_ref, safe="")
    right = urllib.parse.quote(to_ref, safe="")
    return f"{API_ROOT}/repos/{repo}/compare/{left}...{right}"


def fetch_compare(
    repository: str,
    from_ref: str,
    to_ref: str,
    token: str | None = None,
    timeout: float = 30,
) -> object:
    """Fetch the GitHub compare payload for two tags."""

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "keres-release-notes",
        "X-GitHub-Api-Version": _API_VERSION,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    request = urllib.request.Request(
        compare_url(repository, from_ref, to_ref), headers=headers
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def build_document(
    payload: object, from_ref: str, to_ref: str
) -> dict[str, object]:
    """Build the JSON document consumed by `release_notes.py`."""

    total = payload.get("total_commits") if isinstance(payload, dict) else 0
    if not isinstance(total, int):
        total = 0
    return {
        "from": from_ref,
        "to": to_ref,
        "total_commits": total,
        "contributors": collect_contributors(payload),
    }


def _write(document: dict[str, object], output: Path | None) -> None:
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if output:
        output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Collect GitHub contributors for a Keres release."
    )
    parser.add_argument(
        "--repository",
        default=os.environ.get("GITHUB_REPOSITORY"),
        help="owner/name (default: GITHUB_REPOSITORY)",
    )
    parser.add_argument(
        "--version", required=True, help="release version, e.g. 0.9.0"
    )
    parser.add_argument(
        "--to", help="end tag (default: v<version>)"
    )
    parser.add_argument(
        "--from",
        dest="from_ref",
        help="start tag (default: previous changelog version)",
    )
    parser.add_argument(
        "--changelog",
        type=Path,
        default=Path("CHANGELOG.md"),
        help="changelog path (default: CHANGELOG.md)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"),
        help="GitHub token (default: GITHUB_TOKEN or GH_TOKEN)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="write JSON here instead of stdout",
    )
    args = parser.parse_args(argv)

    version = release_notes.normalize_version(args.version)
    to_ref = (args.to or f"v{version}").strip()

    from_ref = args.from_ref.strip() if args.from_ref else None
    if from_ref is None:
        try:
            changelog = args.changelog.read_text(encoding="utf-8")
            section = release_notes.extract_section(changelog, version)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

        if section.previous is None:
            _write(
                {
                    "from": None,
                    "to": to_ref,
                    "total_commits": 0,
                    "contributors": [],
                },
                args.output,
            )
            return 0
        from_ref = f"v{section.previous}"

    if from_ref == to_ref:
        _write(
            {
                "from": from_ref,
                "to": to_ref,
                "total_commits": 0,
                "contributors": [],
            },
            args.output,
        )
        return 0

    if not args.repository:
        print(
            "error: --repository is required when GITHUB_REPOSITORY is unset",
            file=sys.stderr,
        )
        return 1

    try:
        payload = fetch_compare(
            args.repository, from_ref, to_ref, token=args.token
        )
    except (
        urllib.error.HTTPError,
        urllib.error.URLError,
        TimeoutError,
        ValueError,
    ) as exc:
        print(f"error: could not collect contributors: {exc}", file=sys.stderr)
        return 1

    document = build_document(payload, from_ref, to_ref)
    total = document["total_commits"]
    commits = payload.get("commits") if isinstance(payload, dict) else None
    if isinstance(total, int) and isinstance(commits, list) and total > len(commits):
        print(
            f"warning: GitHub returned {len(commits)} of {total} commits; "
            "the contributor list may be incomplete",
            file=sys.stderr,
        )

    _write(document, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
