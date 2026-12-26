# Release process

Keres uses tag-driven releases. The workflow in
`.github/workflows/release.yml` publishes the crates, builds binary archives,
and creates the GitHub release.

## Versioning

- The workspace version lives in `Cargo.toml` under
  `[workspace.package]`.
- `keres`, `keres-cli`, and `keres-memlock` share that version. Their path
  dependencies also pin the matching version (`keres-memlock` in
  `Cargo.toml`, `keres` in `keres-cli/Cargo.toml`), so keep those pins in
  sync when bumping.
- `keres` depends on the matching published `keres-memlock` version, and
  `keres-cli` depends on the matching published `keres` version, so the
  crates must be published in that order.
- The container format version is independent of the crate version. Format
  compatibility is documented in
  [Compatibility and versioning](./architecture.md#compatibility-and-versioning).

## Release checklist

1. **Update the version.** Bump `[workspace.package].version` and the matching
   dependency version pins in `Cargo.toml` (`keres-memlock`) and
   `keres-cli/Cargo.toml` (`keres`), then run `cargo update --workspace` if
   needed.
2. **Update the changelog.** Add a `## [<version>] - YYYY-MM-DD` section to
   `CHANGELOG.md` describing user impact, format changes, and upgrade notes.
   The release job publishes this section as the GitHub release body, and
   fails if it is missing, undated, or empty.
3. **Run the gates.**

   ```console
   $ cargo test --workspace --all-targets --locked
   $ cargo test --workspace --doc --locked
   $ cargo test -p keres --features memlock --locked
   $ cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
   $ cargo fmt --all -- --check
   $ cargo doc --workspace --no-deps --locked
   $ cargo semver-checks --package keres
   $ cargo publish --dry-run --locked -p keres-memlock
   $ cargo package --locked -p keres --list
   $ mdbook build docs
   $ python3 -m unittest discover -s packaging -p 'test_*.py'
   ```

   The release workflow also runs `cargo-semver-checks`. It derives the
   release type from `[workspace.package].version`, so bump to the next minor
   version before the check if the release contains breaking API changes.
   `cargo publish --dry-run -p keres` only resolves once the matching
   `keres-memlock` version is on crates.io; CI runs that check conditionally
   and otherwise lists the package with `cargo package --list`.

4. **Commit the release.** The release workflow requires the tag to be on
   `main`.
5. **Tag and push.**

   ```console
   $ git tag v0.7.1
   $ git push origin v0.7.1
   ```

6. **Approve the deployment.** The workflow uses the protected `release`
   environment; a reviewer must approve before publishing.

## What the workflow does

1. Verifies the tag is an ancestor of `main` and matches the workspace
   version.
2. Runs `cargo test --workspace --locked` plus the feature-gated memory-lock
   tests.
3. Publishes `keres-memlock`, waits for it to appear on crates.io, publishes
   `keres`, waits again, then publishes `keres-cli`.
4. Builds the CLI for Linux (`x86_64-unknown-linux-gnu`), macOS
   (`aarch64-apple-darwin` and `x86_64-apple-darwin`), and Windows
   (`x86_64-pc-windows-msvc`).
5. Packages each binary with a SHA-256 checksum and build-provenance
   attestation.
6. Renders Homebrew, Scoop, and winget manifests from the archives, embedding
   each archive's SHA-256 (see `packaging/`).
7. Generates release notes from the matching changelog section, adds
   installation, download-verification, documentation, and contributor
   sections, then creates the GitHub release with the archives, per-file
   checksums, an aggregate `SHA256SUMS`, the desktop archives, and a Linux GUI
   AppImage.
8. Pushes the rendered Homebrew and Scoop manifests into their channel
   repositories when `PACKAGING_TOKEN` is configured (see
   [Package channels](#package-channels)).

The publish step is idempotent: a version already present on crates.io is
skipped, so a failed release can be re-run from the same tag. The CLI publish
retries while the registry index catches up.

## Package channels

The `packaging` job renders the manifests and uploads them as the `packaging`
workflow artifact; the `out/` directory does not exist in the repository.
`packaging/render.py` embeds each archive's SHA-256, so the channels verify the
download without an OS code-signing certificate.

The `publish-manifests` job then pushes the rendered files into the channel
repositories:

- `Keres-rs/homebrew-keres`: `Formula/keres-cli.rb`
- `Keres-rs/scoop-keres`: `bucket/keres-cli.json`

Package names distinguish the parts: `keres-cli` is the CLI, `keres-desktop` is
the GUI, and the bare name `keres` is the library crate.

That job is optional. It only runs when the `PACKAGING_TOKEN` secret is set, it
skips a channel repository that does not exist yet, and it is marked
`continue-on-error`, so a packaging problem can never fail a release. A
manifest that would not change is left untouched.

winget is not automatic. Its manifests live in `microsoft/winget-pkgs`, so a
maintainer submits a pull request: download the `packaging` artifact from the
release run and add the three `out/winget/*.yaml` files under
`manifests/k/Keres-rs/keres-cli/<version>/`.

To render by hand instead of using the artifact:

```console
$ python3 packaging/render.py --version <version> --dist dist --out out
```

`--dist` must contain the release archives. Add `--allow-missing` only when
rendering an older release that predates a target; the Windows archive is
always required.

### One-time channel setup

1. Create the public repositories `Keres-rs/homebrew-keres` and
   `Keres-rs/scoop-keres`.
2. Create a fine-grained personal access token with **Contents: Read and
   write** on both repositories and add it to this repository as the
   `PACKAGING_TOKEN` Actions secret. Without the secret the release skips
   channel publishing.

Once a channel is published:

```console
$ brew install Keres-rs/keres/keres-cli      # macOS and Linux
$ scoop bucket add keres https://github.com/Keres-rs/scoop-keres
$ scoop install keres-cli                    # Windows
$ winget install --id Keres-rs.keres-cli     # Windows
```

These channels pin the release archive's SHA-256, so they verify the download
without an OS code-signing certificate.

## Verifying a release

Every release attaches `SHA256SUMS`, which covers all CLI and desktop archives.
Download the archive and `SHA256SUMS` into the same directory, then:

```console
$ sha256sum --check --ignore-missing SHA256SUMS
```

On macOS use `shasum -a 256 --check --ignore-missing SHA256SUMS`.

The archives also carry GitHub build-provenance attestations. With the GitHub
CLI installed:

```console
$ gh attestation verify keres-cli-v<version>-x86_64-unknown-linux-gnu.tar.gz \
    --repo Keres-rs/keres
```

An attestation binds the archive to the workflow run and commit that produced
it. A package-manager install already verifies the pinned hash, so this is
mainly for people downloading an archive directly.

## One-time repository setup

- Configure **Trusted Publishing** on crates.io for `keres-memlock`, `keres`,
  and `keres-cli`, pointing at `Keres-rs/keres` and
  `.github/workflows/release.yml`. For a crate that has never been published,
  complete crates.io's pending trusted-publisher setup first.
- Create a `release` environment in GitHub with required reviewers.
- Allow `id-token: write` and `attestations: write` in the repository's
  Actions policy.

## Supported versions

Keres is pre-1.0. Security fixes are applied to the latest published release
(currently the 0.9.x line). Only the current container format is supported;
legacy formats must be decrypted with the release that wrote them. A 0.5.x
vault can be upgraded in place with `keres migrate`.

## Release notes

`CHANGELOG.md` is the source of truth for user-visible changes. The
`github-release` job runs `packaging/release_notes.py`, which extracts the
section for the release version and wraps it in a consistent release body:

- a title, release date, and short project description;
- the reviewed changelog section, grouped by `Added`, `Changed`, `Fixed`, and
  `Security`;
- library, CLI, binary, and package-manager installation commands;
- `SHA256SUMS` and build-provenance verification steps;
- a `Contributors` section listing commit authors between the previous and
  current tags, with bot accounts removed and duplicates collapsed;
- links to the documentation, the full changelog, and the comparison against
  the previous tag.

The job fails when the section is missing, undated, or empty. This is
deliberate: a release must not fall back to an auto-generated pull-request
list. Preview the body for the current workspace version with:

```console
$ python3 packaging/release_notes.py --version 0.9.1 --tag v0.9.1
```

The generator and collector have unit tests in
`packaging/test_release_notes.py` and `packaging/test_contributors.py`; CI also
generates notes for the current version so a version bump without a changelog
entry is caught before release.

Contributors are collected by `packaging/contributors.py` through the GitHub
compare API. The workflow passes the previous tag from the changelog and the
current release tag, removes bots, and deduplicates authors. Collection is
advisory: if GitHub is unavailable the release still proceeds, and the
`Contributors` section is omitted rather than failing the release. Preview both
steps locally with:

```console
$ python3 packaging/contributors.py --version 0.9.1 --output /tmp/contributors.json
$ python3 packaging/release_notes.py --version 0.9.1 \
    --contributors /tmp/contributors.json
```
