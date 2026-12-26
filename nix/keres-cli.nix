{
  lib,
  rustPlatform,
  rev ? "unknown",
}:

let
  cargoToml = builtins.fromTOML (builtins.readFile ../Cargo.toml);
  version = cargoToml.workspace.package.version;
in

rustPlatform.buildRustPackage {
  pname = "keres-cli";
  inherit version;

  src = lib.cleanSource ../.;

  cargoLock.lockFile = ../Cargo.lock;

  # The repository root is a workspace containing the library, CLI, and
  # memory-locking crates. Build just the CLI package so the output contains
  # the `keres` binary.
  cargoBuildFlags = [
    "-p"
    "keres-cli"
  ];

  # Tests are exercised separately by the flake check.
  doCheck = false;

  meta = with lib; {
    description = "CLI for keres: encrypted vaults and single-file encryption with metadata protection";
    homepage = "https://github.com/Keres-rs/keres";
    license = licenses.asl20;
    mainProgram = "keres";
    platforms = platforms.unix;
  };
}
