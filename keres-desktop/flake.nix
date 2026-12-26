{
  description = "Keres Desktop dev env flake";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, rust-overlay, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        overlays = [ (import rust-overlay) ];
        pkgs = import nixpkgs {
          inherit system overlays;
        };
        rustToolchain = pkgs.rust-bin.stable.latest.default;

        # Iced (winit) build/runtime libraries. wgpu uses Vulkan/GL through
        # libloading, and rfd's portal backend loads libdbus at runtime with
        # zenity as its fallback. Wayland and X11 libraries are kept separate
        # so each dev shell only carries the selected display backend.
        commonLibraries = with pkgs; [
          fontconfig
          freetype
          libGL
          libglvnd
          libxkbcommon
          xkeyboard-config
          vulkan-loader
          dbus
        ];
        waylandLibraries = with pkgs; [ wayland ];
        x11Libraries = with pkgs; [
          libx11
          libxcursor
          libxrandr
          libxi
        ];

        mkDevShell = { libraries, runHint }: pkgs.mkShell {
          buildInputs = [
            rustToolchain
            pkgs.pkg-config
            pkgs.clang
            pkgs.cmake
          ] ++ libraries;

          LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath libraries;

          # libxkbcommon needs the XKB data files, not just the library.
          XKB_CONFIG_ROOT = "${pkgs.xkeyboard-config}/share/X11/xkb";

          # Prefer the Vulkan backend; the GLES/EGL path panics on some setups
          # (e.g. incomplete EGL in this environment). wgpu falls back to the
          # tiny-skia software renderer when Vulkan is unavailable.
          WGPU_BACKEND = "vulkan";

          RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";

          shellHook = ''
            echo "Keres Desktop GUI dev shell"
            echo "${runHint}"
          '';
        };

      in
      {
        devShells.default = mkDevShell {
          libraries = commonLibraries ++ waylandLibraries;
          runHint = "Run 'cargo run' to build and launch (Wayland)";
        };

        devShells.x11 = mkDevShell {
          libraries = commonLibraries ++ x11Libraries;
          runHint = "Run 'cargo run --no-default-features --features x11' to build and launch (X11)";
        };
      }
    );
}
