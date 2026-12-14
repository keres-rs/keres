#!/usr/bin/env python3
"""Build professional GitHub release notes from the reviewed changelog.

The release workflow passes the version extracted from `Cargo.toml`. This
script finds the matching `## [<version>] - <date>` section in `CHANGELOG.md`,
then surrounds it with a short introduction, installation instructions,
download-verification steps, and documentation links. The changelog stays the
source of truth; a missing, undated, or empty section fails the release instead
of publishing generic notes.

Usage:

    python3 packaging/release_notes.py --version 0.9.0 --output notes.md

Write to stdout by omitting --output.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPOSITORY = "Keres-rs/keres"
CHANGELOG_URL = f"https://github.com/{REPOSITORY}/blob/main/CHANGELOG.md"
DOCS_URL = "https://keres-rs.github.io"

_HEADING = re.compile(
    r"^## \[(?P<version>[^\]]+)\](?: - (?P<date>\d{4}-\d{2}-\d{2}))?\s*$"
)
_LINK_DEFINITION = re.compile(r"^\[[^\]]+\]:\s+\S+")


@dataclass(frozen=True)
class Section:
    """One released changelog section and the release before it."""

    version: str
    date: str
    body: str
    previous: str | None


def normalize_version(value: str) -> str:
    """Accept `0.9.0` or `v0.9.0` and return the bare version."""

    value = value.strip()
    return value[1:] if value.startswith("v") else value


def extract_section(changelog: str, version: str) -> Section:
    """Return the changelog section for `version`.

    Raises `ValueError` when the section is absent, is the `Unreleased`
    section, has no release date, or has no content.
    """

    version = normalize_version(version)
    if version == "Unreleased":
        raise ValueError("release notes cannot be generated from Unreleased")

    lines = changelog.splitlines()
    headings: list[tuple[int, str, str | None]] = []
    for index, line in enumerate(lines):
        match = _HEADING.match(line)
        if match:
            headings.append(
                (index, match.group("version"), match.group("date"))
            )

    target = next(
        (heading for heading in headings if heading[1] == version), None
    )
    if target is None:
        raise ValueError(
            f"CHANGELOG.md has no '## [{version}] - <date>' section"
        )

    start = target[0] + 1
    end = len(lines)
    for index, _, _ in headings:
        if index > target[0]:
            end = index
            break

    # Link definitions such as `[0.8.3]: https://...` follow the final
    # section; they are not release notes.
    for index in range(start, end):
        if _LINK_DEFINITION.match(lines[index]):
            end = index
            break

    body = "\n".join(lines[start:end]).strip()
    if not body:
        raise ValueError(f"the changelog section for {version} is empty")

    release_date = target[2]
    if release_date is None:
        raise ValueError(
            f"the changelog section for {version} must have a release date"
        )

    previous = next(
        (
            heading[1]
            for heading in headings
            if heading[0] > target[0] and heading[1] != "Unreleased"
        ),
        None,
    )

    return Section(
        version=version,
        date=release_date,
        body=body,
        previous=previous,
    )


def _cargo_requirement(version: str) -> str:
    """Return the semver requirement shown in the install snippet."""

    parts = version.split(".")
    if not parts or not parts[0].isdigit():
        return version
    if int(parts[0]) >= 1:
        return parts[0]
    if len(parts) >= 2 and parts[1].isdigit():
        return f"{parts[0]}.{parts[1]}"
    return version


def _changelog_links(section: Section) -> str:
    links = [f"- [Full changelog]({CHANGELOG_URL})"]
    if section.previous:
        compare = (
            f"https://github.com/{REPOSITORY}/compare/"
            f"v{section.previous}...v{section.version}"
        )
        links.append(f"- [Changes since v{section.previous}]({compare})")
    else:
        links.append(
            f"- [All releases](https://github.com/{REPOSITORY}/releases)"
        )
    return "\n".join(links)


def build_notes(section: Section, tag: str | None = None) -> str:
    """Render a complete Markdown release body."""

    tag = (tag or f"v{section.version}").strip()
    requirement = _cargo_requirement(section.version)

    parts = [
        f"# Keres {tag}",
        f"**Released:** {section.date}",
        (
            "Keres is a security-first encrypted vault and file-encryption "
            "tool. These notes are the reviewed changelog for this release."
        ),
        "## What's changed",
        section.body,
        "## Installation",
        "\n".join(
            [
                f"- **Library:** add `keres = \"{requirement}\"` to `Cargo.toml`.",
                (
                    f"- **CLI:** `cargo install keres-cli "
                    f"--version {section.version} --locked`."
                ),
                "- **Prebuilt binaries:** download an archive from the assets below.",
                (
                    "- **Package managers:** see the "
                    f"[installation guide]({DOCS_URL}/install.html)."
                ),
            ]
        ),
        "## Verifying the release",
        "\n".join(
            [
                (
                    "Each archive is covered by `SHA256SUMS` and carries a "
                    "GitHub build-provenance attestation. Download the archive "
                    "and `SHA256SUMS` into the same directory, then run:"
                ),
                "",
                "```console",
                "sha256sum --check --ignore-missing SHA256SUMS",
                "```",
                "",
                (
                    "On macOS, use "
                    "`shasum -a 256 --check --ignore-missing SHA256SUMS`. "
                    "To verify the attestation with the GitHub CLI:"
                ),
                "",
                "```console",
                f"gh attestation verify <archive> --repo {REPOSITORY}",
                "```",
            ]
        ),
        "## Documentation",
        "\n".join(
            [
                f"- [Installation]({DOCS_URL}/install.html)",
                f"- [CLI reference]({DOCS_URL}/cli-reference.html)",
                f"- [Security model]({DOCS_URL}/security.html)",
                _changelog_links(section),
            ]
        ),
    ]
    return "\n\n".join(parts).strip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate GitHub release notes from CHANGELOG.md."
    )
    parser.add_argument(
        "--version", required=True, help="release version, e.g. 0.9.0"
    )
    parser.add_argument(
        "--tag",
        help="release tag, e.g. v0.9.0 (default: v<version>)",
    )
    parser.add_argument(
        "--changelog",
        type=Path,
        default=Path("CHANGELOG.md"),
        help="changelog path (default: CHANGELOG.md)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="write the notes to this file instead of stdout",
    )
    args = parser.parse_args(argv)

    try:
        changelog = args.changelog.read_text(encoding="utf-8")
        section = extract_section(changelog, args.version)
        notes = build_notes(section, args.tag)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.output:
        args.output.write_text(notes, encoding="utf-8")
    else:
        sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
