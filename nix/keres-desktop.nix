{
  lib,
  stdenv,
  rustPlatform,
  pkg-config,
  makeWrapper,
  patchelf,
  autoAddDriverRunpath,
  fontconfig,
  freetype,
  libGL,
  libglvnd,
  wayland,
  libxkbcommon,
  xkeyboard-config,
  libx11,
  libxcursor,
  libxrandr,
  libxi,
  vulkan-loader,
  rev ? "unknown",
}:

let
  cargoToml = builtins.fromTOML (builtins.readFile ../keres-desktop/Cargo.toml);
  version = cargoToml.package.version;
in

rustPlatform.buildRustPackage {
  pname = "keres-desktop";
  inherit version;

  src = lib.cleanSource ../.;

  # keres-desktop is a separate Cargo workspace that embeds the root `keres`
  # library through a path dependency. Keep both in the source tree and point
  # Cargo at the desktop workspace's lockfile.
  cargoRoot = "keres-desktop";
  buildAndTestSubdir = "keres-desktop";
  cargoLock.lockFile = ../keres-desktop/Cargo.lock;

  # The GUI has no Rust-level test suite that is useful in the sandbox; the
  # desktop workspace is checked in CI instead.
  doCheck = false;

  nativeBuildInputs = [
    pkg-config
    makeWrapper
    patchelf
    autoAddDriverRunpath
  ];

  buildInputs = [
    fontconfig
    freetype
    libGL
    libglvnd
    wayland
    libxkbcommon
    xkeyboard-config
    libx11
    libxcursor
    libxrandr
    libxi
    vulkan-loader
  ];

  postInstall = ''
    install -Dm644 keres-desktop/packaging/keres-desktop.desktop \
      $out/share/applications/keres-desktop.desktop
    install -Dm644 keres-desktop/packaging/keres-desktop.png \
      $out/share/icons/hicolor/512x512/apps/keres-desktop.png
    install -Dm644 assets/keres.svg \
      $out/share/icons/hicolor/scalable/apps/keres-desktop.svg
  '';

  postFixup = lib.optionalString stdenv.hostPlatform.isLinux ''
    # winit/wgpu load Wayland, X11, xkbcommon, and Vulkan through dlopen, so
    # their libraries need to be reachable even when they are not direct
    # NEEDED entries of the executable.
    rpath=$(patchelf --print-rpath $out/bin/keres-desktop)
    patchelf --set-rpath "$rpath:${lib.makeLibraryPath [
      wayland
      libxkbcommon
      libx11
      libxcursor
      libxrandr
      libxi
      vulkan-loader
      libGL
      libglvnd
    ]}" $out/bin/keres-desktop

    wrapProgram $out/bin/keres-desktop \
      --set XKB_CONFIG_ROOT ${xkeyboard-config}/share/X11/xkb
  '';

  meta = with lib; {
    description = "Keres Desktop: encrypted vaults, password store, and file containers";
    homepage = "https://github.com/Keres-rs/keres";
    license = licenses.asl20;
    mainProgram = "keres-desktop";
    platforms = platforms.linux;
  };
}
