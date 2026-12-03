#!/bin/sh
# Builds the native release archive for this machine, the one install.sh
# downloads: dist/einfachllm-<version>-<os>-<arch>.tar.gz (a .zip holding
# einfachllm.exe on Windows) plus dist/SHA256SUMS.
#
#   sh scripts/package-release.sh                 # version from rust/dataplane/Cargo.toml
#   sh scripts/package-release.sh --target x86_64-apple-darwin   # Intel build on an Apple-silicon Mac
#   sh scripts/package-release.sh --sums-only     # only rewrite dist/SHA256SUMS
#
# Run it once per platform (Linux on the oldest glibc you support, e.g. Debian
# bookworm; macOS on a Mac; Windows in Git Bash), collect every archive in one
# dist/, run --sums-only there and attach the archives and dist/SHA256SUMS to
# the release.
#
# Options:
#   --version X    must match the Cargo version unless --allow-version-mismatch
#   --target T     a Rust target triple (cross build; the smoke test is skipped
#                  when the host cannot run it)
#   --out-dir D    default: dist
#   --skip-smoke   do not start the packaged gateway (scripts/smoke-release.mjs)
#   --require-smoke  fail instead of warning when this host cannot run the build
#   --sums-only    skip the build, rewrite SHA256SUMS for the archives in out-dir
#
# Needs: cargo, node + npm (Node 22+), tar, sha256sum or shasum; on Windows
# the system's bsdtar (%SystemRoot%\System32\tar.exe) writes the .zip.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
manifest="$root/rust/dataplane/Cargo.toml"
out_dir="$root/dist"
version=
target=
smoke=1
require_smoke=0
sums_only=0
allow_mismatch=0

die() { printf 'package-release: %s\n' "$*" >&2; exit 1; }
say() { printf '==> %s\n' "$*"; }
need_arg() { [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --version) need_arg "$@"; version="${2#v}"; shift 2 ;;
        --target) need_arg "$@"; target="$2"; shift 2 ;;
        --out-dir) need_arg "$@"; out_dir="$2"; shift 2 ;;
        --skip-smoke) smoke=0; shift ;;
        --require-smoke) require_smoke=1; shift ;;
        --sums-only) sums_only=1; shift ;;
        --allow-version-mismatch) allow_mismatch=1; shift ;;
        -h | --help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
done
case "$out_dir" in /*) ;; *) out_dir="$PWD/$out_dir" ;; esac

if command -v sha256sum >/dev/null 2>&1; then
    sums() { sha256sum "$@"; }
elif command -v shasum >/dev/null 2>&1; then
    sums() { shasum -a 256 "$@"; }
else
    die "neither sha256sum nor shasum is installed"
fi

# SHA256SUMS lists every archive in out_dir, so archives built on other
# machines and copied in are covered too.
write_sums() {
    (
        cd "$out_dir"
        set --
        for archive in einfachllm-*.tar.gz einfachllm-*.zip; do
            [ -f "$archive" ] && set -- "$@" "$archive"
        done
        [ $# -gt 0 ] || die "no einfachllm-*.tar.gz or einfachllm-*.zip in $out_dir"
        sums "$@" >SHA256SUMS.new
        mv SHA256SUMS.new SHA256SUMS
    )
    say "$out_dir/SHA256SUMS:"
    sed 's/^/    /' "$out_dir/SHA256SUMS"
}

if [ "$sums_only" = 1 ]; then
    write_sums
    exit 0
fi

for tool in cargo node npm tar; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool missing: $tool"
done

cargo_version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$manifest")"
[ -n "$cargo_version" ] || die "could not read the workspace version from $manifest"
if [ -z "$version" ]; then
    version="$cargo_version"
elif [ "$version" != "$cargo_version" ] && [ "$allow_mismatch" = 0 ]; then
    die "--version $version differs from Cargo version $cargo_version (bump it, or pass --allow-version-mismatch)"
fi

# os/arch name the archive exactly as install.sh looks for it.
if [ -n "$target" ]; then
    case "$target" in
        x86_64-*) arch=x86_64 ;;
        aarch64-*) arch=aarch64 ;;
        *) die "unsupported target architecture: $target" ;;
    esac
    case "$target" in
        *-apple-darwin) os=macos ;;
        *-linux-*) os=linux ;;
        *-windows-*) os=windows ;;
        *) die "unsupported target OS: $target" ;;
    esac
    target_dir="$root/rust/dataplane/target/$target/release"
else
    case "$(uname -s)" in
        Linux) os=linux ;;
        Darwin) os=macos ;;
        MINGW* | MSYS* | CYGWIN*) os=windows ;;
        *) die "unsupported OS: $(uname -s)" ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) die "unsupported architecture: $(uname -m)" ;;
    esac
    target_dir="$root/rust/dataplane/target/release"
fi
exe=einfachllm
[ "$os" = windows ] && exe=einfachllm.exe
binary="$target_dir/$exe"
name="einfachllm-$version-$os-$arch"
stage="$out_dir/$name"

say "Building $name"
if [ -n "$(git -C "$root" status --porcelain 2>/dev/null)" ]; then
    printf 'package-release: warning: the working tree has uncommitted changes\n' >&2
fi

say "Admin UI (frontend/)"
(cd "$root/frontend" && npm ci && npm run build)
say "Documentation site (site/)"
(cd "$root/site" && npm ci && SITE_BASE=/docs/ npm run build)
say "Gateway binary"
if [ -n "$target" ]; then
    cargo build --release --locked --manifest-path "$manifest" --target "$target"
else
    cargo build --release --locked --manifest-path "$manifest"
fi
[ -f "$binary" ] || die "cargo produced no binary at $binary"

archive="$name.tar.gz"
[ "$os" = windows ] && archive="$name.zip"
say "Packaging $out_dir/$archive"
mkdir -p "$out_dir"
rm -rf "$stage" "$out_dir/$archive"
mkdir -p "$stage/static"
cp "$binary" "$stage/$exe"
cp -R "$root/frontend/dist" "$stage/static/app"
cp -R "$root/site/.vitepress/dist" "$stage/static/docs"
cp "$root/LICENSE" "$root/NOTICE" "$stage/"
chmod 755 "$stage/$exe"
chmod -R a+rX "$stage"
if [ "$os" = windows ]; then
    # Windows' own bsdtar writes a zip (-a picks the format from the name);
    # the GNU tar Git Bash puts first on PATH cannot.
    command -v cygpath >/dev/null 2>&1 || die "packaging for Windows runs in Git Bash (needs cygpath)"
    bsdtar="$(cygpath -u "${SYSTEMROOT:-C:\\Windows}")/System32/tar.exe"
    [ -x "$bsdtar" ] || die "Windows tar not found at $bsdtar"
    (cd "$out_dir" && "$bsdtar" -a -cf "$archive" "$name")
# Owner/group of the build user are meaningless on the user's machine.
elif tar --version 2>/dev/null | grep -q 'GNU tar'; then
    tar -C "$out_dir" --owner=0 --group=0 --numeric-owner -czf "$out_dir/$archive" "$name"
else
    tar -C "$out_dir" --uid 0 --gid 0 -czf "$out_dir/$archive" "$name"
fi
rm -rf "$stage"

if [ "$smoke" = 1 ]; then
    host_runs=1
    if [ -n "$target" ]; then
        case "$(uname -s)-$(uname -m)" in
            Linux-x86_64) [ "$os-$arch" = linux-x86_64 ] || host_runs=0 ;;
            Linux-aarch64) [ "$os-$arch" = linux-aarch64 ] || host_runs=0 ;;
            Darwin-*) [ "$os" = macos ] || host_runs=0 ;; # Rosetta runs x86_64
            # uname -m reports the emulated CPU in an x64 shell on ARM64
            # Windows; the processor variables name the machine. ARM64
            # Windows runs both, an x64 machine only x64.
            MINGW* | MSYS*)
                case "$os-$arch" in
                    windows-x86_64) ;;
                    windows-aarch64)
                        case "${PROCESSOR_ARCHITEW6432:-} ${PROCESSOR_ARCHITECTURE:-} ${PROCESSOR_IDENTIFIER:-}" in
                            *ARM64* | *ARMv8*) ;;
                            *) host_runs=0 ;;
                        esac ;;
                    *) host_runs=0 ;;
                esac ;;
            *) host_runs=0 ;;
        esac
    fi
    if [ "$host_runs" = 1 ]; then
        say "Smoke test (scripts/smoke-release.mjs)"
        node "$root/scripts/smoke-release.mjs" "$out_dir/$archive"
    elif [ "$require_smoke" = 1 ]; then
        die "this host cannot run $os-$arch, and --require-smoke forbids skipping the smoke test"
    else
        printf 'package-release: warning: this host cannot run %s; smoke test skipped\n' "$os-$arch" >&2
    fi
fi

write_sums
say "Done: $out_dir/$archive"
