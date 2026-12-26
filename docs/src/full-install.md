# Building from source

The repository is a Cargo workspace with the library at the root, the CLI in
`keres-cli/`, and the optional memory-locking crate in `keres-memlock/`.

## Prerequisites

- Rust 1.85 or newer via rustup
- Git
- Optional: mdBook for the documentation
- Optional: Nix, for a reproducible shell and build

```console
$ git clone https://github.com/Keres-rs/keres.git
$ cd keres
```

## Build and test

```console
$ cargo build --workspace
$ cargo test --workspace --all-targets
$ cargo test --workspace --doc
```

Memory locking is an optional feature and is tested separately:

```console
$ cargo test -p keres --features memlock
```

The CLI binary is written to `target/debug/keres`; a release build goes to
`target/release/keres`:

```console
$ cargo build --release -p keres-cli
```

The release profile enables LTO, one codegen unit, and symbol stripping. The
CLI additionally uses `opt-level = "z"`.

## Lint and documentation gates

These are the same gates CI runs:

```console
$ cargo fmt --all -- --check
$ cargo clippy --workspace --all-targets -- -D warnings
$ cargo doc --workspace --no-deps
$ cargo deny check
```

## Build the book

```console
$ cargo install mdbook
$ mdbook serve docs
```

`mdbook build docs` writes the static site to `docs/book/`.

## Nix

```console
$ nix develop                     # rustc, cargo, clippy, rustfmt, rust-analyzer, mdbook
$ nix build .#keres-cli           # CLI (also the default package)
$ nix build .#keres-desktop       # Linux desktop GUI (Wayland)
$ nix build .#keres-desktop-x11   # Linux desktop GUI (X11-only)
$ nix run . -- help               # run the CLI from the flake
$ nix run .#keres-desktop         # launch the desktop GUI
```

The flake can also be imported as an input (`github:Keres-rs/keres`), exposing
`packages.<system>.keres-cli`, `packages.<system>.keres-desktop`,
`packages.<system>.keres-desktop-x11`, and `overlays.default`. A plain
`default.nix` is provided for non-flake use.

The flake reads package versions from `Cargo.toml` and the desktop
`keres-desktop/Cargo.toml`, so release builds and the flake stay in sync.

## Fuzzing

The `fuzz/` directory is a separate Cargo workspace:

```console
$ cd fuzz
$ cargo fuzz run read_container
$ cargo fuzz run parse_manifest
$ cargo fuzz run parse_config
$ cargo fuzz run sanitize
```

Fuzz targets require the nightly toolchain selected by
`fuzz/rust-toolchain.toml`.
