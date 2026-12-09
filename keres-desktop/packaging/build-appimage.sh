#!/usr/bin/env bash
# Build a Linux AppImage for Keres Desktop (GUI only).
#
# Usage, from the repository root:
#   keres-desktop/packaging/build-appimage.sh [output-dir]
#
# Environment:
#   KERES_DESKTOP_BINARY         release binary to package
#                               (default: keres-desktop/target/release/keres-desktop)
#   VERSION                      label used in the file name (default: dev)
#   ARCH                         AppImage architecture label (default: x86_64)
#   LINUXDEPLOY                  linuxdeploy executable (default: linuxdeploy)
#   APPIMAGETOOL                 appimagetool executable (default: appimagetool)
#   APPIMAGE_EXTRACT_AND_RUN=1   run the tools without FUSE (used in CI)
#
# The app icon is generated from assets/keres.svg; keres-desktop.png in this
# directory is that export committed so the build does not need Inkscape.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out_dir="${1:-$root/dist}"
version="${VERSION:-dev}"
arch="${ARCH:-x86_64}"
binary="${KERES_DESKTOP_BINARY:-$root/keres-desktop/target/release/keres-desktop}"
assets="$root/keres-desktop/packaging"
name="keres-desktop"

[[ -x "$binary" ]] || { echo "error: binary not found or not executable: $binary" >&2; exit 1; }

linuxdeploy="${LINUXDEPLOY:-linuxdeploy}"
appimagetool="${APPIMAGETOOL:-appimagetool}"
for tool in "$linuxdeploy" "$appimagetool"; do
    command -v "$tool" >/dev/null || {
        echo "error: $tool not found on PATH" >&2
        exit 1
    }
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

appdir="$work/AppDir"
install -d \
    "$appdir/usr/bin" \
    "$appdir/usr/share/applications" \
    "$appdir/usr/share/icons/hicolor/512x512/apps" \
    "$appdir/usr/share/icons/hicolor/scalable/apps" \
    "$out_dir"

install -m 0755 "$binary" "$appdir/usr/bin/$name"
install -m 0644 "$assets/$name.desktop" "$appdir/usr/share/applications/$name.desktop"
install -m 0644 "$assets/$name.png" "$appdir/$name.png"
install -m 0644 "$assets/$name.png" "$appdir/usr/share/icons/hicolor/512x512/apps/$name.png"
install -m 0644 "$root/assets/keres.svg" "$appdir/usr/share/icons/hicolor/scalable/apps/$name.svg"

# Bundle the shared libraries the binary needs. GPU drivers (libGL, libvulkan)
# stay on the host: bundling one stack would break other machines.
"$linuxdeploy" \
    --appdir "$appdir" \
    --executable "$appdir/usr/bin/$name" \
    --desktop-file "$appdir/usr/share/applications/$name.desktop" \
    --icon-file "$assets/$name.png"

output="$out_dir/${name}-${version}-${arch}.AppImage"
ARCH="$arch" "$appimagetool" "$appdir" "$output"
echo "built $output"
