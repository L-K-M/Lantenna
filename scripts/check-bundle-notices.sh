#!/usr/bin/env bash
# Assert that the license notices are inside the built packages. ci.yml and
# release.yml run the same checks so they cannot drift: a green CI bundles job
# must mean the release check would pass too. A failure names the file:
# "exit code 1" alone does not say which notice is missing from which package.
#
#   scripts/check-bundle-notices.sh macos <dir containing Lantenna.app>
#   scripts/check-bundle-notices.sh linux <path/to.deb> <path/to.AppImage>
set -euo pipefail

# The file must exist and not be empty.
require() {
  [[ -s "$1" ]] || { echo "check-bundle-notices: missing or empty: $1" >&2; exit 1; }
}

# A line of the file must match the pattern.
contains() {
  grep -q -- "$2" "$1" || { echo "check-bundle-notices: $1 has no line '$2'" >&2; exit 1; }
}

mode="${1:-}"
case "$mode" in
  macos)
    res="${2:?usage: $0 macos <dir containing Lantenna.app>}/Lantenna.app/Contents/Resources"
    for f in Third-Party-Notices.txt Rust-Licenses.html; do
      require "$res/$f"
    done
    contains "$res/Third-Party-Notices.txt" '^tauri '
    contains "$res/Third-Party-Notices.txt" '^svelte '
    contains "$res/Third-Party-Notices.txt" '^objc2 '
    contains "$res/Rust-Licenses.html" 'Copyright notices for The Rust Standard Library'
    ;;
  linux)
    # The callers glob *.deb: more than one match would shift the AppImage
    # out of position, so reject extra arguments outright.
    [ "$#" -eq 3 ] || { echo "usage: $0 linux <deb> <AppImage>" >&2; exit 2; }
    deb="$2"
    appimage="$(realpath -e "$3")"
    doc=usr/share/doc/lantenna
    tmp=
    trap 'rm -rf "$tmp"' EXIT
    tmp="$(mktemp -d)"
    dpkg-deb -x "$deb" "$tmp/deb"
    # The CLI embeds the plugin outside our Cargo graph. Recheck its
    # upstream version and notices whenever the shipped binary changes.
    plugin=usr/lib/Lantenna/gstreamer-1.0/libgsttauriasset.so
    require "$tmp/deb/$plugin"
    printf '%s  %s\n' 7e94585bd146e20022df4fee574f10967840bae9ded3b5099a13b182cdb0d2f8 "$tmp/deb/$plugin" | sha256sum -c -
    contains "$tmp/deb/$doc/copyright" "^Files: $plugin$"
    contains "$tmp/deb/$doc/Third-Party-Notices.txt" '^gst-plugin-tauri 0.0.2$'
    (cd "$tmp" && "$appimage" --appimage-extract 'usr/share/*' >/dev/null)
    for root in "$tmp/deb" "$tmp/squashfs-root"; do
      for f in copyright Third-Party-Notices.txt Rust-Licenses.html; do
        require "$root/$doc/$f"
      done
      contains "$root/$doc/copyright" '^Files: usr/bin/lantenna$'
      contains "$root/$doc/Third-Party-Notices.txt" '^tauri '
      contains "$root/$doc/Third-Party-Notices.txt" '^gtk '
      contains "$root/$doc/Third-Party-Notices.txt" '^option-ext '
      contains "$root/$doc/Third-Party-Notices.txt" '^osmium-ui '
    done
    # The AppImage also carries its Ubuntu libraries' and runtime's notices.
    require "$tmp/squashfs-root/$doc/SOURCES.txt"
    require "$tmp/squashfs-root/usr/share/doc/libglib2.0-0/copyright"
    contains "$tmp/squashfs-root/$doc/Third-Party-Notices.txt" 'Bundled system libraries'
    contains "$tmp/squashfs-root/$doc/Third-Party-Notices.txt" 'type2-runtime'
    ;;
  *)
    echo "usage: $0 macos <dir containing Lantenna.app> | linux <deb> <AppImage>" >&2
    exit 2
    ;;
esac
