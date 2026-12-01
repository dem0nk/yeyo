#!/bin/sh
# Installs, updates or removes yeyo on Linux or macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/dem0nk/yeyo/master/install.sh | sh
#
# Running it again updates yeyo to the latest release.
#
# Environment variables:
#   YEYO_INSTALL_DIR  where yeyo goes (default: /usr/local/bin)
#   YEYO_VERSION      a release tag such as v0.1.1 (default: the latest release)
#   YEYO_UNINSTALL=1  remove yeyo from YEYO_INSTALL_DIR instead

set -eu

REPO="dem0nk/yeyo"

say() {
    printf 'yeyo-install: %s\n' "$*"
}

fail() {
    printf 'yeyo-install: error: %s\n' "$*" >&2
    exit 1
}

has() {
    command -v "$1" >/dev/null 2>&1
}

detect_os() {
    case "$(uname -s)" in
        Linux) echo linux ;;
        Darwin) echo macos ;;
        *) fail "unsupported operating system: $(uname -s) (yeyo runs on Linux, macOS and Windows)" ;;
    esac
}

detect_arch() {
    case "$(uname -m)" in
        x86_64 | amd64) echo amd64 ;;
        aarch64 | arm64) echo arm64 ;;
        *) fail "unsupported CPU: $(uname -m) (yeyo is built for x86-64 and ARM64)" ;;
    esac
}

download() {
    url="$1"
    out="$2"
    # Give up on a stalled connection instead of hanging, retrying a few times first.
    if has curl; then
        curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 20 --speed-limit 1024 \
            --speed-time 30 --retry 3 --retry-delay 2 -o "$out" "$url"
    elif has wget; then
        # BusyBox wget, as on Alpine, has no --https-only or --tries; every URL here is https anyway.
        if wget --help 2>&1 | grep -q -- --https-only; then
            wget -q --https-only --timeout=30 --tries=3 -O "$out" "$url"
        else
            wget -q -T 30 -O "$out" "$url"
        fi
    else
        fail "neither curl nor wget is installed"
    fi
}

sha256_of() {
    if has sha256sum; then
        sha256sum "$1" | cut -d' ' -f1
    elif has shasum; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        fail "neither sha256sum nor shasum is installed, so the download can't be verified"
    fi
}

# Runs a command directly, or with sudo when the folder isn't writable.
as_owner_of() {
    dir="$1"
    shift
    if [ -w "$dir" ]; then
        "$@"
    elif has sudo; then
        sudo "$@"
    else
        fail "$dir is not writable and sudo is not available; set YEYO_INSTALL_DIR to a folder you own"
    fi
}

uninstall() {
    dir="$1"
    target="$dir/yeyo"
    if [ ! -e "$target" ]; then
        say "yeyo is not installed in $dir; nothing to remove"
        return
    fi
    [ -w "$dir" ] || say "removing $target needs administrator rights; asking sudo"
    as_owner_of "$dir" rm -f "$target"
    say "removed $target"
}

install_yeyo() {
    dir="$1"
    os="$(detect_os)"
    arch="$(detect_arch)"
    name="yeyo-$os-$arch"
    archive="$name.tar.gz"
    version="${YEYO_VERSION:-}"

    case "$version" in
        "") base="https://github.com/$REPO/releases/latest/download" ;;
        v*) base="https://github.com/$REPO/releases/download/$version" ;;
        *) fail "YEYO_VERSION must be a release tag such as v0.1.1, not '$version'" ;;
    esac

    has tar || fail "tar is not installed"
    has install || fail "install is not installed"

    tmp="$(mktemp -d 2>/dev/null || mktemp -d -t yeyo)"
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 130' INT TERM

    say "downloading $archive (${version:-latest})"
    download "$base/$archive" "$tmp/$archive" ||
        fail "could not download $base/$archive"
    download "$base/SHA256SUMS" "$tmp/SHA256SUMS" ||
        fail "could not download $base/SHA256SUMS"

    expected="$(awk -v file="$archive" '$2 == file { print $1 }' "$tmp/SHA256SUMS")"
    [ -n "$expected" ] || fail "SHA256SUMS has no entry for $archive"
    actual="$(sha256_of "$tmp/$archive")"
    [ "$actual" = "$expected" ] ||
        fail "checksum mismatch for $archive (expected $expected, got $actual)"
    say "checksum verified"

    tar -xzf "$tmp/$archive" -C "$tmp"
    new="$tmp/$name/yeyo"
    [ -f "$new" ] || fail "$archive does not contain $name/yeyo"
    target="$dir/yeyo"

    old_version=""
    if [ -f "$target" ]; then
        if cmp -s "$new" "$target"; then
            say "$("$target" -V) is already installed at $target"
            return
        fi
        old_version="$("$target" -V 2>/dev/null || echo "an unknown version")"
    fi

    if [ ! -d "$dir" ] && ! mkdir -p "$dir" 2>/dev/null; then
        say "creating $dir needs administrator rights; asking sudo"
        has sudo || fail "cannot create $dir and sudo is not available; set YEYO_INSTALL_DIR to a folder you own"
        sudo mkdir -p "$dir"
    fi
    [ -w "$dir" ] || say "installing to $dir needs administrator rights; asking sudo"
    # install(1) gives the file to whoever runs it, not the owner recorded in the archive.
    as_owner_of "$dir" install -m 755 "$new" "$target"

    new_version="$("$target" -V)"
    if [ -n "$old_version" ]; then
        say "updated $old_version -> $new_version at $target"
    else
        say "installed $new_version to $target"
    fi
    case ":$PATH:" in
        *":$dir:"*) ;;
        *) say "note: $dir is not on your PATH; add it, or run $target" ;;
    esac
    say "capture needs root: run 'sudo yeyo', or see https://dem0nk.github.io/yeyo/getting-started/permissions.html"
}

main() {
    dir="${YEYO_INSTALL_DIR:-/usr/local/bin}"
    case "${YEYO_UNINSTALL:-}" in
        "" | 0) install_yeyo "$dir" ;;
        1) uninstall "$dir" ;;
        *) fail "YEYO_UNINSTALL must be 1 to remove yeyo, not '$YEYO_UNINSTALL'" ;;
    esac
}

# Everything runs from this last line, so a script cut off mid-download does nothing.
main "$@"
