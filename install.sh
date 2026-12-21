#!/bin/sh
# einfachllm installer for Linux and macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/einfachllm/einfachllm/main/install.sh | sh
#
# Downloads the native release archive for this OS/CPU, verifies it against the
# release's SHA256SUMS, unpacks it under EINFACHLLM_INSTALL_DIR and puts an
# `einfachllm` launcher into EINFACHLLM_BIN_DIR. Needs no root, sends nothing
# but the downloads, and never touches the gateway's data directory.
#
# Options (flags after `sh -s --`, or the environment variables):
#   --version X      EINFACHLLM_VERSION      release to install (default: latest), e.g. 0.3.0
#   --install-dir D  EINFACHLLM_INSTALL_DIR  default: ~/.local/share/einfachllm
#   --bin-dir D      EINFACHLLM_BIN_DIR      default: ~/.local/bin
#                    EINFACHLLM_DOWNLOAD_URL release download base (mirror / air-gapped);
#                                            needs an explicit version
#
# Release assets this script expects (maintainers): einfachllm-<version>-<os>-<arch>.tar.gz
# with <os> in {linux, macos} and <arch> in {x86_64, aarch64}, one top-level
# directory holding the `einfachllm` binary (and static/), listed in SHA256SUMS.

# Everything runs inside main, called on the last line: a download cut off
# halfway through `curl | sh` executes nothing.
main() {
    set -eu

    repo="einfachllm/einfachllm"
    version="${EINFACHLLM_VERSION:-}"
    install_dir="${EINFACHLLM_INSTALL_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/einfachllm}"
    bin_dir="${EINFACHLLM_BIN_DIR:-$HOME/.local/bin}"
    download_url="${EINFACHLLM_DOWNLOAD_URL:-}"

    while [ $# -gt 0 ]; do
        case "$1" in
            --version) need_arg "$@"; version="$2"; shift 2 ;;
            --version=*) version="${1#*=}"; shift ;;
            --install-dir) need_arg "$@"; install_dir="$2"; shift 2 ;;
            --install-dir=*) install_dir="${1#*=}"; shift ;;
            --bin-dir) need_arg "$@"; bin_dir="$2"; shift 2 ;;
            --bin-dir=*) bin_dir="${1#*=}"; shift ;;
            -h | --help) usage; return 0 ;;
            *) die "unknown option: $1 (see --help)" ;;
        esac
    done

    case "$(uname -s)" in
        Linux) os=linux ;;
        Darwin) os=macos ;;
        *) die "unsupported operating system: $(uname -s). This installer covers Linux and macOS; on Windows download the einfachllm-<version>-windows-<arch>.zip release asset, and see https://github.com/$repo/blob/main/docs/quickstart.md for Docker and building from source." ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) die "unsupported CPU architecture: $(uname -m)" ;;
    esac
    # An x86_64 shell under Rosetta on Apple silicon: take the native build.
    if [ "$os" = macos ] && [ "$arch" = x86_64 ] &&
        [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
        arch=aarch64
    fi

    if command -v curl >/dev/null 2>&1; then
        fetcher=curl
    elif command -v wget >/dev/null 2>&1; then
        fetcher=wget
    else
        die "neither curl nor wget is installed"
    fi
    for tool in tar mkdir mv rm; do
        command -v "$tool" >/dev/null 2>&1 || die "required tool missing: $tool"
    done
    if command -v sha256sum >/dev/null 2>&1; then
        sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
    elif command -v shasum >/dev/null 2>&1; then
        sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
    else
        die "neither sha256sum nor shasum is installed; cannot verify the download"
    fi

    version="${version#v}"
    if [ -z "$version" ]; then
        [ -z "$download_url" ] || die "EINFACHLLM_DOWNLOAD_URL needs an explicit version (--version or EINFACHLLM_VERSION)"
        say "Looking up the latest release"
        version="$(latest_version)"
        [ -n "$version" ] || die "could not determine the latest release of $repo; pass --version"
    fi
    case "$version" in
        *[!0-9A-Za-z.+-]*) die "invalid version: $version" ;;
    esac
    [ -n "$download_url" ] || download_url="https://github.com/$repo/releases/download/v$version"
    download_url="${download_url%/}"

    asset="einfachllm-$version-$os-$arch.tar.gz"
    tmp="$(mktemp -d 2>/dev/null || mktemp -d -t einfachllm)"
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 130' INT TERM

    say "Downloading einfachllm $version for $os-$arch"
    fetch "$download_url/SHA256SUMS" "$tmp/SHA256SUMS" ||
        die "could not download $download_url/SHA256SUMS (does release v$version exist?)"
    expected="$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/SHA256SUMS")"
    if [ -z "$expected" ]; then
        printf 'einfachllm install: release %s has no archive for %s-%s.\n' "$version" "$os" "$arch" >&2
        printf 'Archives in this release:\n' >&2
        awk '{ sub(/^\*/, "", $2); print "  " $2 }' "$tmp/SHA256SUMS" | grep '\.tar\.gz$' >&2 || true
        printf 'Alternatives: the Docker quickstart or a build from source, see\n  https://github.com/%s/blob/main/docs/quickstart.md\n' "$repo" >&2
        exit 1
    fi
    fetch "$download_url/$asset" "$tmp/$asset" || die "could not download $download_url/$asset"
    actual="$(sha256 "$tmp/$asset")"
    [ "$actual" = "$expected" ] || die "checksum mismatch for $asset (expected $expected, got $actual); nothing was installed"

    mkdir "$tmp/unpacked"
    tar -xzf "$tmp/$asset" -C "$tmp/unpacked" || die "could not unpack $asset"
    set -- "$tmp/unpacked"/*
    [ $# -eq 1 ] && [ -d "$1" ] || die "unexpected archive layout: expected one top-level directory"
    [ -f "$1/einfachllm" ] || die "unexpected archive layout: no einfachllm binary"
    chmod +x "$1/einfachllm"

    # Swap in the new release only after everything above succeeded.
    target="$install_dir/einfachllm-$version"
    mkdir -p "$install_dir" "$bin_dir"
    rm -rf "$target.new"
    mv "$1" "$target.new"
    rm -rf "$target"
    mv "$target.new" "$target"

    # A launcher rather than a symlink: the binary finds its admin UI in
    # static/ beside the path it was started from, and macOS reports the
    # symlink's path, not the target's.
    launcher="$bin_dir/einfachllm"
    rm -f "$launcher.new"
    printf '#!/bin/sh\nexec %s "$@"\n' "$(quote "$target/einfachllm")" >"$launcher.new"
    chmod 755 "$launcher.new"
    mv -f "$launcher.new" "$launcher"

    # Drop the releases this one replaces (all live under install_dir).
    for old in "$install_dir"/einfachllm-*; do
        if [ -d "$old" ] && [ "$old" != "$target" ]; then
            rm -rf "$old"
        fi
    done

    say "Installed einfachllm $version to $target"
    say "Launcher: $launcher"
    case ":${PATH:-}:" in
        *":$bin_dir:"*) run="einfachllm" ;;
        *)
            run="$launcher"
            say ""
            say "$bin_dir is not on your PATH. Add it, e.g.:"
            say "  echo 'export PATH=\"$bin_dir:\$PATH\"' >> ~/.profile"
            ;;
    esac
    say ""
    say "Start it with:"
    say "  $run serve"
    say "Or choose the admin pages and the first provider beforehand:"
    say "  $run init"
    say "It creates its data directory, writes the master key to a private file (path shown on startup) and opens the admin UI."
}

say() { printf '%s\n' "$*"; }

die() {
    printf 'einfachllm install: %s\n' "$*" >&2
    exit 1
}

need_arg() {
    [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"
}

usage() {
    if [ -f "$0" ] && head -n 2 "$0" | grep -q 'einfachllm installer'; then
        sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
    else
        say "usage: install.sh [--version X] [--install-dir D] [--bin-dir D]"
    fi
}

# Single-quote a path for the generated launcher.
quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

fetch() {
    if [ "$fetcher" = curl ]; then
        curl --proto '=https,http' -fsSL --retry 3 -o "$2" "$1"
    else
        wget -q -O "$2" "$1"
    fi
}

# The latest tag from the redirect github.com answers for /releases/latest,
# which needs no API token and has no API rate limit.
latest_version() {
    if [ "$fetcher" = curl ]; then
        url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest")" || return 0
    else
        url="$(wget -q -S --max-redirect=0 -O /dev/null "https://github.com/$repo/releases/latest" 2>&1 |
            awk 'tolower($1) == "location:" { print $2 }' | tr -d '\r' | tail -n 1)" || true
    fi
    case "$url" in
        */releases/tag/*) tag="${url##*/releases/tag/}"; printf '%s\n' "${tag#v}" ;;
    esac
}

main "$@"
