#!/usr/bin/env python3
"""Tests for packaging/contributors.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import contributors  # noqa: E402

PAYLOAD = {
    "total_commits": 7,
    "commits": [
        {
            "author": {"login": "alice"},
            "commit": {"author": {"name": "Alice"}},
        },
        {
            "author": {"login": "alice"},
            "commit": {"author": {"name": "Alice"}},
        },
        {
            "author": {"login": "bob"},
            "commit": {"author": {"name": "Bob"}},
        },
        {
            "author": {"login": "dependabot[bot]"},
            "commit": {"author": {"name": "dependabot[bot]"}},
        },
        {
            "author": {"login": "keres-release-bot"},
            "commit": {"author": {"name": "Keres Release Bot"}},
        },
        {
            "author": {"login": "GitHub-Actions"},
            "commit": {"author": {"name": "GitHub Actions"}},
        },
        {
            "author": None,
            "commit": {"author": {"name": "Carol"}},
        },
        {
            "author": {"login": "not a login"},
            "commit": {"author": {"name": "Dave"}},
        },
    ],
}


class BotTests(unittest.TestCase):
    def test_recognizes_bot_accounts(self) -> None:
        for value in (
            "dependabot[bot]",
            "@dependabot",
            "github-actions",
            "keres-release-bot",
            "renovate[bot]",
            "some-service-bot",
        ):
            with self.subTest(value=value):
                self.assertTrue(contributors.is_bot(value))

    def test_keeps_human_accounts(self) -> None:
        for value in ("alice", "Aahantrikha", "yashsio", "botany"):
            with self.subTest(value=value):
                self.assertFalse(contributors.is_bot(value))


class CollectContributorsTests(unittest.TestCase):
    def test_deduplicates_excludes_bots_and_sorts(self) -> None:
        self.assertEqual(
            contributors.collect_contributors(PAYLOAD),
            [
                {"login": "alice"},
                {"login": "bob"},
                {"name": "Carol"},
                {"name": "Dave"},
            ],
        )

    def test_handles_empty_and_malformed_payloads(self) -> None:
        self.assertEqual(contributors.collect_contributors({}), [])
        self.assertEqual(
            contributors.collect_contributors({"commits": "nope"}), []
        )
        self.assertEqual(
            contributors.collect_contributors({"commits": [None, 1, "x"]}), []
        )

    def test_falls_back_to_a_name_for_unmapped_authors(self) -> None:
        payload = {
            "commits": [
                {
                    "author": None,
                    "commit": {"author": {"name": "  Carol  "}},
                }
            ]
        }
        self.assertEqual(
            contributors.collect_contributors(payload), [{"name": "Carol"}]
        )


class CompareUrlTests(unittest.TestCase):
    def test_quotes_tag_names(self) -> None:
        self.assertEqual(
            contributors.compare_url(
                "Keres-rs/keres", "v0.8.3", "v0.9.0"
            ),
            "https://api.github.com/repos/Keres-rs/keres/compare/"
            "v0.8.3...v0.9.0",
        )
        self.assertEqual(
            contributors.compare_url("Keres-rs/keres", "a/b", "c d"),
            "https://api.github.com/repos/Keres-rs/keres/compare/"
            "a%2Fb...c%20d",
        )


class BuildDocumentTests(unittest.TestCase):
    def test_builds_the_release_notes_input(self) -> None:
        document = contributors.build_document(
            PAYLOAD, "v1.1.0", "v1.2.0"
        )
        self.assertEqual(document["from"], "v1.1.0")
        self.assertEqual(document["to"], "v1.2.0")
        self.assertEqual(document["total_commits"], 7)
        self.assertEqual(
            document["contributors"],
            [
                {"login": "alice"},
                {"login": "bob"},
                {"name": "Carol"},
                {"name": "Dave"},
            ],
        )

    def test_invalid_total_falls_back_to_zero(self) -> None:
        document = contributors.build_document(
            {"total_commits": "many", "commits": []}, "a", "b"
        )
        self.assertEqual(document["total_commits"], 0)


class CommandTests(unittest.TestCase):
    def test_derives_the_previous_tag_from_the_changelog(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            changelog = root / "CHANGELOG.md"
            changelog.write_text(
                "# Changelog\n\n"
                "## [1.2.0] - 2026-12-14\n\n- new\n\n"
                "## [1.1.0] - 2026-12-01\n\n- old\n",
                encoding="utf-8",
            )
            output = root / "contributors.json"

            with mock.patch.object(
                contributors,
                "fetch_compare",
                return_value=PAYLOAD,
            ) as fetch:
                status = contributors.main(
                    [
                        "--repository",
                        "Keres-rs/keres",
                        "--version",
                        "1.2.0",
                        "--changelog",
                        str(changelog),
                        "--token",
                        "test-token",
                        "--output",
                        str(output),
                    ]
                )

            self.assertEqual(status, 0)
            fetch.assert_called_once_with(
                "Keres-rs/keres",
                "v1.1.0",
                "v1.2.0",
                token="test-token",
            )
            document = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(document["from"], "v1.1.0")
            self.assertEqual(len(document["contributors"]), 4)

    def test_first_release_writes_an_empty_document(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            changelog = root / "CHANGELOG.md"
            changelog.write_text(
                "# Changelog\n\n## [1.0.0] - 2026-12-14\n\n- first\n",
                encoding="utf-8",
            )
            output = root / "contributors.json"

            with mock.patch.object(
                contributors, "fetch_compare"
            ) as fetch:
                status = contributors.main(
                    [
                        "--repository",
                        "Keres-rs/keres",
                        "--version",
                        "1.0.0",
                        "--changelog",
                        str(changelog),
                        "--output",
                        str(output),
                    ]
                )

            self.assertEqual(status, 0)
            fetch.assert_not_called()
            document = json.loads(output.read_text(encoding="utf-8"))
            self.assertIsNone(document["from"])
            self.assertEqual(document["contributors"], [])

    def test_api_failure_returns_an_error(self) -> None:
        error = urllib.error.URLError("offline")
        stderr = StringIO()
        with mock.patch.object(
            contributors, "fetch_compare", side_effect=error
        ), redirect_stderr(stderr):
            status = contributors.main(
                [
                    "--repository",
                    "Keres-rs/keres",
                    "--version",
                    "1.2.0",
                    "--from",
                    "v1.1.0",
                ]
            )

        self.assertEqual(status, 1)
        self.assertIn("could not collect contributors", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
