# Installation

Keres has two installable parts and a few optional extras:

| Component | Package | Install with |
|---|---|---|
| Library | `keres` | `cargo add keres` |
| CLI | `keres-cli` (binary: `keres`) | `cargo install keres-cli` |
| Desktop (Linux) | `keres-desktop` | `nix run github:Keres-rs/keres#keres-desktop` |
| Nix flake | `keres-cli`, `keres-desktop` | `nix run github:Keres-rs/keres#keres-cli` |
| Source build | workspace | `git clone` + `cargo build` |
| Documentation | mdBook sources | `mdbook serve docs` |

The library and CLI do not depend on each other at runtime. Install only what
you need.

## Nix

The repository is a flake exposing both binaries:

```console
$ nix run github:Keres-rs/keres#keres-cli -- --help
$ nix run github:Keres-rs/keres#keres-desktop
```

Or add it as a flake input and use the packages or overlay:

```nix
{
  inputs.keres = {
    url = "github:Keres-rs/keres";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  # inputs.keres.packages.${system}.keres-cli
  # inputs.keres.packages.${system}.keres-desktop
  # inputs.keres.overlays.default
}
```

The flake currently targets `x86_64-linux` and `aarch64-linux`; the desktop
package is Linux-only. A `default.nix` is also provided for non-flake use.

The quickest CLI installs use a package manager, which verifies the release
archive's SHA-256 for you:

```console
$ brew install Keres-rs/keres/keres-cli      # macOS and Linux
$ scoop bucket add keres https://github.com/Keres-rs/scoop-keres
$ scoop install keres-cli                    # Windows
$ winget install --id Keres-rs.keres-cli     # Windows
```

## Platform support

Keres targets the stable Rust toolchain and supports:

| Platform | Status | Notes |
|---|---|---|
| Linux | Tested in CI | POSIX permissions and `flock` locking |
| macOS | Tested in CI | POSIX permissions and `flock` locking |
| Windows | Tested in CI | `LockFileEx` locking and native `rename` |
| Other Unix-like systems | Best effort | Needs `std::fs`, `flock`, and a working OS random source |

The minimum supported Rust version (MSRV) is **1.85**.

## Requirements

- Rust 1.85 or newer (install via [rustup](https://rustup.rs/)).
- A filesystem that supports atomic rename within a directory. Local
  filesystems do; some network and FUSE filesystems do not.
- Enough memory for Argon2id. The default KDF uses 64 MiB per derivation.

## Next steps

- [Install the library](./library-install.md)
- [Install the CLI](./cli-install.md)
- [Build from source](./full-install.md)
- [Quick start](./usage.md)
