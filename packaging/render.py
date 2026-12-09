#!/usr/bin/env python3
"""Render package-manager manifests for a Keres release.

The release workflow builds the CLI archives first, then calls this script with
the version and the directory holding those archives. Each manifest embeds the
SHA-256 of the artifact it points at, so the package manager verifies the
download instead of relying on an OS code-signing certificate.

Outputs (under --out):

    Formula/keres-cli.rb                     Homebrew (macOS arm64/intel, Linux x86_64)
    scoop/keres-cli.json                     Scoop
    winget/Keres-rs.keres-cli.yaml           winget version manifest
    winget/Keres-rs.keres-cli.installer.yaml winget installer manifest
    winget/Keres-rs.keres-cli.locale.en-US.yaml  winget default locale

The package is named `keres-cli`; the bare name `keres` is the library crate.
The installed command is still `keres`.

Usage:

    python3 packaging/render.py --version 0.8.0 --dist dist --out out

Add --allow-missing to render the platforms that exist when an older release
predates a matrix target; the Windows archive is always required.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPOSITORY = "Keres-rs/keres"
REPOSITORY_URL = f"https://github.com/{REPOSITORY}"
LICENSE_URL = f"{REPOSITORY_URL}/blob/main/LICENSE"
HOMEPAGE = REPOSITORY_URL
LICENSE = "Apache-2.0"
SUMMARY = "Command-line client for Keres encrypted storage"
DESCRIPTION = (
    "Keres CLI is the reference command-line client for Keres, an embedded "
    "encrypted storage engine with authenticated file storage, encrypted "
    "names and directory structure, crash-safe updates, key rotation, and "
    "recovery."
)
PUBLISHER = "Keres-rs"
PACKAGE_ID = "Keres-rs.keres-cli"
WINGET_MANIFEST_VERSION = "1.28.0"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def release_url(tag: str, name: str) -> str:
    return f"https://github.com/{REPOSITORY}/releases/download/{tag}/{name}"


def archive_names(tag: str) -> dict[str, str]:
    return {
        "mac_arm": f"keres-cli-{tag}-aarch64-apple-darwin.tar.gz",
        "mac_intel": f"keres-cli-{tag}-x86_64-apple-darwin.tar.gz",
        "linux_x64": f"keres-cli-{tag}-x86_64-unknown-linux-gnu.tar.gz",
        "win_x64": f"keres-cli-{tag}-x86_64-pc-windows-msvc.zip",
    }


def render_formula(version: str, tag: str, hashes: dict[str, str], names: dict[str, str]) -> str:
    def arch_block(directive: str, key: str) -> str:
        return (
            f"    {directive} do\n"
            f'      url "{release_url(tag, names[key])}"\n'
            f'      sha256 "{hashes[key]}"\n'
            "    end"
        )

    mac_blocks = []
    if "mac_arm" in hashes:
        mac_blocks.append(arch_block("on_arm", "mac_arm"))
    if "mac_intel" in hashes:
        mac_blocks.append(arch_block("on_intel", "mac_intel"))
    mac_section = ""
    if mac_blocks:
        mac_section = "\n  on_macos do\n" + "\n\n".join(mac_blocks) + "\n  end\n"

    linux_blocks = []
    if "linux_x64" in hashes:
        linux_blocks.append(arch_block("on_intel", "linux_x64"))
    linux_section = ""
    if linux_blocks:
        linux_section = "\n  on_linux do\n" + "\n\n".join(linux_blocks) + "\n  end\n"

    return (
        "class KeresCli < Formula\n"
        f'  desc "{SUMMARY}"\n'
        f'  homepage "{HOMEPAGE}"\n'
        f'  version "{version}"\n'
        f'  license "{LICENSE}"\n'
        + mac_section
        + linux_section
        + "\n  def install\n"
        '    bin.install "keres"\n'
        "  end\n"
        "\n  test do\n"
        '    system "#{bin}/keres", "--version"\n'
        "  end\n"
        "end\n"
    )


def render_scoop(version: str, tag: str, hashes: dict[str, str]) -> dict:
    return {
        "version": version,
        "description": SUMMARY,
        "homepage": HOMEPAGE,
        "license": LICENSE,
        "architecture": {
            "64bit": {
                "url": release_url(tag, f"keres-cli-{tag}-x86_64-pc-windows-msvc.zip"),
                "hash": hashes["win_x64"],
            }
        },
        "bin": "keres.exe",
        "checkver": {"github": REPOSITORY_URL},
        "autoupdate": {
            "architecture": {
                "64bit": {
                    "url": (
                        f"{REPOSITORY_URL}/releases/download/v$version/"
                        "keres-cli-v$version-x86_64-pc-windows-msvc.zip"
                    )
                }
            }
        },
    }


def render_winget(version: str, tag: str, hashes: dict[str, str]) -> dict[str, str]:
    version_manifest = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.{WINGET_MANIFEST_VERSION}.schema.json
PackageIdentifier: {PACKAGE_ID}
PackageVersion: {version}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: {WINGET_MANIFEST_VERSION}
"""

    installer_manifest = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.{WINGET_MANIFEST_VERSION}.schema.json
PackageIdentifier: {PACKAGE_ID}
PackageVersion: {version}
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: keres.exe
    PortableCommandAlias: keres
Installers:
  - Architecture: x64
    InstallerUrl: {release_url(tag, f"keres-cli-{tag}-x86_64-pc-windows-msvc.zip")}
    InstallerSha256: {hashes["win_x64"].upper()}
ManifestType: installer
ManifestVersion: {WINGET_MANIFEST_VERSION}
"""

    locale_manifest = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.{WINGET_MANIFEST_VERSION}.schema.json
PackageIdentifier: {PACKAGE_ID}
PackageVersion: {version}
PackageLocale: en-US
Publisher: {PUBLISHER}
PublisherUrl: {REPOSITORY_URL}
PublisherSupportUrl: {REPOSITORY_URL}/issues
PackageName: Keres CLI
PackageUrl: {REPOSITORY_URL}
License: {LICENSE}
LicenseUrl: {LICENSE_URL}
ShortDescription: {SUMMARY}
Description: {DESCRIPTION}
Tags:
  - encryption
  - vault
  - cryptography
  - cli
ManifestType: defaultLocale
ManifestVersion: {WINGET_MANIFEST_VERSION}
"""

    return {
        f"{PACKAGE_ID}.yaml": version_manifest,
        f"{PACKAGE_ID}.installer.yaml": installer_manifest,
        f"{PACKAGE_ID}.locale.en-US.yaml": locale_manifest,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="workspace version, e.g. 0.8.0")
    parser.add_argument("--dist", required=True, type=Path, help="directory with release archives")
    parser.add_argument("--out", required=True, type=Path, help="output directory")
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help=(
            "skip archives that are absent instead of failing (e.g. a target "
            "added after the release was published); manifests omit the "
            "missing platform"
        ),
    )
    args = parser.parse_args()

    version = args.version.lstrip("v")
    tag = f"v{version}"
    names = archive_names(tag)

    hashes: dict[str, str] = {}
    missing: list[str] = []
    for key, name in names.items():
        path = args.dist / name
        if not path.is_file():
            if args.allow_missing:
                missing.append(key)
                continue
            print(f"error: missing release archive: {path}", file=sys.stderr)
            return 1
        hashes[key] = sha256(path)

    # Scoop and winget describe a single Windows artifact, so they cannot be
    # rendered partially: a missing Windows archive is always fatal.
    if "win_x64" not in hashes:
        print(
            "error: the Windows archive is required for Scoop and winget",
            file=sys.stderr,
        )
        return 1

    if missing:
        print(
            f"warning: skipping missing archives: {', '.join(missing)}",
            file=sys.stderr,
        )

    formula_dir = args.out / "Formula"
    scoop_dir = args.out / "scoop"
    winget_dir = args.out / "winget"
    for directory in (formula_dir, scoop_dir, winget_dir):
        directory.mkdir(parents=True, exist_ok=True)

    (formula_dir / "keres-cli.rb").write_text(
        render_formula(version, tag, hashes, names), encoding="utf-8"
    )
    (scoop_dir / "keres-cli.json").write_text(
        json.dumps(render_scoop(version, tag, hashes), indent=2) + "\n", encoding="utf-8"
    )
    for filename, content in render_winget(version, tag, hashes).items():
        (winget_dir / filename).write_text(content, encoding="utf-8")

    print(f"rendered manifests for v{version} into {args.out}")
    for key in names:
        if key in hashes:
            print(f"  {key}: sha256 {hashes[key]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
