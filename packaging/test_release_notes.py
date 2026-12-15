#!/usr/bin/env python3
"""Tests for packaging/release_notes.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_notes  # noqa: E402

CHANGELOG = """# Changelog

## [Unreleased]

- Pending change.

## [1.2.0] - 2026-12-14

### Added

- A new feature.

### Security

- A security fix.

## [1.1.0] - 2026-12-01

### Fixed

- An older fix.

## [1.0.0] - 2026-11-01

### Added

- The first release.

[1.2.0]: https://example.invalid/1.2.0
[1.1.0]: https://example.invalid/1.1.0
"""


class ExtractSectionTests(unittest.TestCase):
    def test_extracts_requested_section_and_previous_release(self) -> None:
        section = release_notes.extract_section(CHANGELOG, "1.2.0")

        self.assertEqual(section.version, "1.2.0")
        self.assertEqual(section.date, "2026-12-14")
        self.assertEqual(section.previous, "1.1.0")
        self.assertIn("### Added", section.body)
        self.assertIn("A new feature.", section.body)
        self.assertIn("### Security", section.body)
        self.assertNotIn("An older fix.", section.body)

    def test_accepts_a_tag_prefix(self) -> None:
        section = release_notes.extract_section(CHANGELOG, "v1.2.0")
        self.assertEqual(section.version, "1.2.0")

    def test_requires_an_exact_version(self) -> None:
        with self.assertRaises(ValueError):
            release_notes.extract_section(CHANGELOG, "1.2")

    def test_rejects_missing_sections(self) -> None:
        with self.assertRaisesRegex(ValueError, "no '## \\[9.9.9\\]"):
            release_notes.extract_section(CHANGELOG, "9.9.9")

    def test_rejects_unreleased(self) -> None:
        with self.assertRaisesRegex(ValueError, "Unreleased"):
            release_notes.extract_section(CHANGELOG, "Unreleased")

    def test_rejects_an_empty_section(self) -> None:
        changelog = "## [1.2.0] - 2026-12-14\n\n## [1.1.0] - 2026-12-01\n\n- old\n"
        with self.assertRaisesRegex(ValueError, "empty"):
            release_notes.extract_section(changelog, "1.2.0")

    def test_rejects_an_undated_section(self) -> None:
        changelog = "## [1.2.0]\n\n- new\n"
        with self.assertRaisesRegex(ValueError, "release date"):
            release_notes.extract_section(changelog, "1.2.0")

    def test_stops_before_link_definitions(self) -> None:
        section = release_notes.extract_section(CHANGELOG, "1.0.0")
        self.assertIn("The first release.", section.body)
        self.assertNotIn("[1.2.0]:", section.body)
        self.assertNotIn("[1.1.0]:", section.body)

    def test_last_release_has_no_previous(self) -> None:
        section = release_notes.extract_section(CHANGELOG, "1.0.0")
        self.assertIsNone(section.previous)


class BuildNotesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.section = release_notes.extract_section(CHANGELOG, "1.2.0")
        self.notes = release_notes.build_notes(self.section)

    def test_has_a_professional_header_and_changelog(self) -> None:
        self.assertTrue(self.notes.startswith("# Keres v1.2.0\n"))
        self.assertIn("**Released:** 2026-12-14", self.notes)
        self.assertIn("## What's changed", self.notes)
        self.assertIn("- A new feature.", self.notes)
        self.assertIn("- A security fix.", self.notes)

    def test_includes_install_and_verification_instructions(self) -> None:
        self.assertIn('keres = "1"', self.notes)
        self.assertIn(
            "cargo install keres-cli --version 1.2.0 --locked", self.notes
        )
        self.assertIn(
            "sha256sum --check --ignore-missing SHA256SUMS", self.notes
        )
        self.assertIn(
            "gh attestation verify <archive> --repo Keres-rs/keres",
            self.notes,
        )

    def test_links_to_the_previous_release(self) -> None:
        self.assertIn(
            "https://github.com/Keres-rs/keres/compare/v1.1.0...v1.2.0",
            self.notes,
        )

    def test_uses_a_custom_tag_when_given(self) -> None:
        notes = release_notes.build_notes(self.section, "v1.2.0-rc.1")
        self.assertTrue(notes.startswith("# Keres v1.2.0-rc.1\n"))

    def test_pre_1_0_requirement_uses_major_and_minor(self) -> None:
        section = release_notes.extract_section(CHANGELOG, "1.2.0")
        section = release_notes.Section(
            version="0.9.0",
            date=section.date,
            body=section.body,
            previous=section.previous,
        )
        notes = release_notes.build_notes(section)
        self.assertIn('keres = "0.9"', notes)

    def test_first_release_links_to_all_releases(self) -> None:
        section = release_notes.extract_section(CHANGELOG, "1.0.0")
        notes = release_notes.build_notes(section)
        self.assertIn(
            "https://github.com/Keres-rs/keres/releases", notes
        )
        self.assertNotIn("compare/", notes)

    def test_includes_contributors_when_provided(self) -> None:
        notes = release_notes.build_notes(
            self.section, contributors=["@alice", "@bob"]
        )
        self.assertIn("## Contributors", notes)
        self.assertIn("- @alice", notes)
        self.assertIn("- @bob", notes)

    def test_omits_contributors_when_empty(self) -> None:
        notes = release_notes.build_notes(self.section, contributors=[])
        self.assertNotIn("## Contributors", notes)


class LoadContributorsTests(unittest.TestCase):
    def test_loads_logins_names_deduplicates_and_sorts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "contributors.json"
            path.write_text(
                json.dumps(
                    {
                        "contributors": [
                            {"login": "bob"},
                            {"login": "Alice"},
                            {"login": "alice"},
                            {"name": "Carol"},
                            "dave",
                        ]
                    }
                ),
                encoding="utf-8",
            )

            self.assertEqual(
                release_notes.load_contributors(path),
                ["@alice", "@bob", "Carol", "@dave"],
            )

    def test_invalid_login_falls_back_to_the_name(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "contributors.json"
            path.write_text(
                json.dumps(
                    {
                        "contributors": [
                            {"login": "not a login", "name": "Dave"}
                        ]
                    }
                ),
                encoding="utf-8",
            )

            self.assertEqual(
                release_notes.load_contributors(path), ["Dave"]
            )

    def test_missing_file_is_a_warning(self) -> None:
        error = StringIO()
        with redirect_stderr(error):
            contributors = release_notes.load_contributors(
                Path("/does/not/exist.json")
            )

        self.assertEqual(contributors, [])
        self.assertIn("omitting the contributors section", error.getvalue())

    def test_malformed_file_is_a_warning(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "contributors.json"
            path.write_text("{not json", encoding="utf-8")
            error = StringIO()

            with redirect_stderr(error):
                contributors = release_notes.load_contributors(path)

            self.assertEqual(contributors, [])
            self.assertIn("could not read", error.getvalue())

    def test_ignores_non_string_entries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "contributors.json"
            path.write_text(
                json.dumps(
                    {
                        "contributors": [
                            {"login": 1, "name": 2},
                            {"login": "alice"},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            self.assertEqual(
                release_notes.load_contributors(path), ["@alice"]
            )


class NormalizeVersionTests(unittest.TestCase):
    def test_strips_only_a_leading_v(self) -> None:
        self.assertEqual(release_notes.normalize_version("v0.9.0"), "0.9.0")
        self.assertEqual(release_notes.normalize_version("0.9.0"), "0.9.0")
        self.assertEqual(release_notes.normalize_version(" v0.9.0 "), "0.9.0")


class CommandTests(unittest.TestCase):
    def test_writes_the_requested_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            changelog = root / "CHANGELOG.md"
            changelog.write_text(CHANGELOG, encoding="utf-8")
            output = root / "notes.md"

            status = release_notes.main(
                [
                    "--version",
                    "1.2.0",
                    "--tag",
                    "v1.2.0",
                    "--changelog",
                    str(changelog),
                    "--output",
                    str(output),
                ]
            )

            self.assertEqual(status, 0)
            self.assertTrue(output.read_text(encoding="utf-8").startswith(
                "# Keres v1.2.0\n"
            ))

    def test_includes_a_contributors_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            changelog = root / "CHANGELOG.md"
            changelog.write_text(CHANGELOG, encoding="utf-8")
            contributors = root / "contributors.json"
            contributors.write_text(
                json.dumps(
                    {"contributors": [{"login": "alice"}]}
                ),
                encoding="utf-8",
            )
            output = root / "notes.md"

            status = release_notes.main(
                [
                    "--version",
                    "1.2.0",
                    "--changelog",
                    str(changelog),
                    "--contributors",
                    str(contributors),
                    "--output",
                    str(output),
                ]
            )

            self.assertEqual(status, 0)
            self.assertIn(
                "## Contributors", output.read_text(encoding="utf-8")
            )

    def test_missing_section_returns_a_clean_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            changelog = Path(directory) / "CHANGELOG.md"
            changelog.write_text(CHANGELOG, encoding="utf-8")
            error = StringIO()

            with redirect_stderr(error):
                status = release_notes.main(
                    [
                        "--version",
                        "9.9.9",
                        "--changelog",
                        str(changelog),
                    ]
                )

            self.assertEqual(status, 1)
            self.assertIn("no '## [9.9.9]", error.getvalue())


if __name__ == "__main__":
    unittest.main()
