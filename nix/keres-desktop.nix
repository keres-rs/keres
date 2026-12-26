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
  waylandSupport ? true,
  x11Support ? false,
  rev ? "unknown",
}:

let
  cargoToml = builtins.fromTOML (builtins.readFile ../keres-desktop/Cargo.toml);
  version = cargoToml.package.version;

  waylandInputs = lib.optionals waylandSupport [ wayland ];
  x11Inputs = lib.optionals x11Support [ libx11 libxcursor libxrandr libxi ];

  # winit/wgpu load the display-server and graphics libraries through dlopen,
  # so their paths need to be in RPATH even when they are not direct NEEDED
  # entries of the executable.
  runtimeInputs =
    [
      libGL
      libglvnd
      libxkbcommon
      vulkan-loader
    ]
    ++ waylandInputs
    ++ x11Inputs;

  cargoBuildFlags =
    if waylandSupport && x11Support then
      [ "--features" "x11" ]
    else if waylandSupport then
      [ ]
    else
      [ "--no-default-features" "--features" "x11" ];
in
assert lib.assertMsg (waylandSupport || x11Support)
  "keres-desktop requires waylandSupport and/or x11Support";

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

  inherit cargoBuildFlags;

  # The GUI has no Rust-level test suite that is useful in the sandbox; the
  # desktop workspace is checked in CI instead.
  doCheck = false;

  nativeBuildInputs = [
    pkg-config
    makeWrapper
    patchelf
    autoAddDriverRunpath
  ];

  buildInputs =
    [
      fontconfig
      freetype
      libGL
      libglvnd
      libxkbcommon
      xkeyboard-config
      vulkan-loader
    ]
    ++ waylandInputs
    ++ x11Inputs;

  postInstall = ''
    install -Dm644 keres-desktop/packaging/keres-desktop.desktop \
      $out/share/applications/keres-desktop.desktop
    install -Dm644 keres-desktop/packaging/keres-desktop.png \
      $out/share/icons/hicolor/512x512/apps/keres-desktop.png
    install -Dm644 assets/keres.svg \
      $out/share/icons/hicolor/scalable/apps/keres-desktop.svg
  '';

  postFixup = lib.optionalString stdenv.hostPlatform.isLinux ''
    rpath=$(patchelf --print-rpath $out/bin/keres-desktop)
    patchelf --set-rpath "$rpath:${lib.makeLibraryPath runtimeInputs}" \
      $out/bin/keres-desktop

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
