{
  description = "Keres: encrypted files, vaults, and CLI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs.lib) genAttrs getExe optionalAttrs;

      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      rev = self.shortRev or self.dirtyShortRev or "unknown";

      forEachSystem =
        perSystem:
        genAttrs systems (
          system:
          let
            pkgs = nixpkgs.legacyPackages.${system};
          in
          perSystem { inherit pkgs system; }
        );

      overlay = final: prev: {
        keres-cli = final.callPackage ./nix/keres-cli.nix { inherit rev; };
        keres = final.keres-cli;
      }
      // optionalAttrs final.stdenv.hostPlatform.isLinux {
        keres-desktop = final.callPackage ./nix/keres-desktop.nix { inherit rev; };
        keres-desktop-x11 = final.callPackage ./nix/keres-desktop.nix {
          inherit rev;
          waylandSupport = false;
          x11Support = true;
        };
      };
    in
    {
      overlays.default = overlay;

      packages = forEachSystem (
        { pkgs, ... }:
        let
          keres-cli = pkgs.callPackage ./nix/keres-cli.nix { inherit rev; };
          packages = {
            inherit keres-cli;
            keres = keres-cli;
            default = keres-cli;
          }
          // optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            keres-desktop = pkgs.callPackage ./nix/keres-desktop.nix { inherit rev; };
            keres-desktop-x11 = pkgs.callPackage ./nix/keres-desktop.nix {
              inherit rev;
              waylandSupport = false;
              x11Support = true;
            };
          };
        in
        packages
      );

      # Development shell: enter with `nix develop`
      devShells = forEachSystem (
        { pkgs, ... }:
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              rustc
              cargo
              clippy
              rustfmt
              rust-analyzer
              mdbook
            ];

            RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";

            shellHook = ''
              echo "keres dev shell — rustc $(rustc --version)"
            '';
          };
        }
      );

      apps = forEachSystem (
        { pkgs, ... }:
        let
          packages = self.packages.${pkgs.stdenv.hostPlatform.system};
          apps = {
            default = {
              type = "app";
              program = getExe packages.keres-cli;
            };
            keres-cli = {
              type = "app";
              program = getExe packages.keres-cli;
            };
          }
          // optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            keres-desktop = {
              type = "app";
              program = getExe packages.keres-desktop;
            };
            keres-desktop-x11 = {
              type = "app";
              program = getExe packages.keres-desktop-x11;
            };
          };
        in
        apps
      );

      checks = forEachSystem (
        { pkgs, ... }:
        {
          keres-tests = pkgs.rustPlatform.buildRustPackage {
            pname = "keres-tests";
            version = "dev";
            src = ./.;
            cargoLock.lockFile = ./Cargo.lock;
            doCheck = true;
            buildPhase = "";
            installPhase = "mkdir -p $out";
          };
        }
      );
    };
}
