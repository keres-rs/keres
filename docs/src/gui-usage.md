# Keres Desktop

`keres-desktop/` is a graphical client for Keres. It is a Rust +
iced application that embeds the library directly; it does not shell out to
the CLI.

The GUI is a separate Cargo workspace and is excluded from the library
workspace. It is a reference consumer and a showcase, not part of the library's
compatibility contract.

## What it shows

- The full vault lifecycle: create with padding and KDF options, unlock, lock,
  verify, migrate a legacy v2 manifest, rotate the master key, and crypto-erase
  an entry.
- Keyslots and recovery: independent passphrases, a one-time recovery kit, and
  recovery of a closed vault.
- The in-memory reader/writer APIs: the password store never writes plaintext
  to a temporary file.
- Unbiased password generation and safer secret handling: generated passwords
  use rejection sampling, secret fields are zeroized when replaced, cleared,
  or dropped, and copied secrets are scrubbed from the clipboard after 30
  seconds.
- Honest security UX: a page that lists the threat model, known limitations,
  and the lack of an independent audit.
- Readability controls: the navbar scales all text from 80% to 300%, and the
  visual style uses rounded cards and panels with a warm amber accent on a dark slate surface.

The app is focused on storage. The generic symmetric, hash, key, and sign
pages were removed so the vault, password store, and file containers lead.

## Install (Linux)

Every release attaches a `keres-desktop-<version>-x86_64.AppImage`. Download it,
make it executable, and run it:

```console
$ chmod +x keres-desktop-*.AppImage
$ ./keres-desktop-*.AppImage
```

Nix users can run it directly from the flake:

```console
$ nix run github:Keres-rs/keres#keres-desktop
```

`keres-desktop` builds the Wayland backend only; use
`github:Keres-rs/keres#keres-desktop-x11` for an X11-only build. Or add
`github:Keres-rs/keres` as a flake input and use
`packages.<system>.keres-desktop` or
`packages.<system>.keres-desktop-x11` (or the `overlays.default` overlay).

The AppImage bundles the GUI and its non-driver libraries; it uses the host's
GPU drivers. It is not code-signed, so verify it against the release
`SHA256SUMS` (see [Verifying a release](./release.md#verifying-a-release))
before running it. macOS and Windows builds are currently tarball/zip only.

## Build and run

On Linux the default build targets Wayland:

```console
cd keres-desktop
cargo run
```

For an X11-only build, or a binary that supports both display servers:

```console
cargo run --no-default-features --features x11
cargo run --features x11
```

A graphical session is required. On Linux, use the included Nix flake for the
toolchain and system libraries for each backend:

```console
cd keres-desktop
nix develop
cargo run
# or, for X11:
nix develop .#x11
cargo run --no-default-features --features x11
```

See `keres-desktop/README.md` for the data layout, `KERES_HOME`, legacy
`~/.krypton` fallback, and development commands.

## Extraction and export caveats

The desktop client will not overwrite an existing destination. File outputs
are staged and committed with a no-clobber rename, and extracting a directory
always creates a new child folder rather than merging into one that already
exists. The destination directory is synced after the commit so the new name
survives a crash.

The no-overwrite check follows the host filesystem. On Windows and macOS the
client rejects a directory whose entries differ only by case, because they
would resolve to one file there. Windows reserved device names (`CON`, `NUL`,
`COM1`, …) are not preflighted and may fail during extraction instead; treat
extraction as best-effort filtering rather than a guarantee on those
platforms.

## Security status

Keres has not had an independent security audit. The desktop app is a showcase
and a reference consumer, not a security boundary. Read the
[security model](./security.md) and the [stability policy](./stability.md)
before using it with high-value data.
