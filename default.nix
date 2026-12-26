let
  inherit (builtins) fromJSON readFile;

  lock = fromJSON (readFile ./flake.lock);
  nixpkgsNode = lock.nodes.${lock.nodes.root.inputs.nixpkgs}.locked;
  nixpkgs =
    if nixpkgsNode.type == "tarball" then
      fetchTarball {
        inherit (nixpkgsNode) url;
        sha256 = nixpkgsNode.narHash;
      }
    else
      fetchTarball {
        url = "https://github.com/${nixpkgsNode.owner}/${nixpkgsNode.repo}/archive/${nixpkgsNode.rev}.tar.gz";
        sha256 = nixpkgsNode.narHash;
      };
in
{
  pkgs ? import nixpkgs { },
}:
let
  inherit (pkgs) lib;

  keres-cli = pkgs.callPackage ./nix/keres-cli.nix { };
  packages = {
    inherit keres-cli;
    keres = keres-cli;
    package = keres-cli;
  }
  // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
    keres-desktop = pkgs.callPackage ./nix/keres-desktop.nix { };
    keres-desktop-x11 = pkgs.callPackage ./nix/keres-desktop.nix {
      waylandSupport = false;
      x11Support = true;
    };
  };
in
packages
