#!/bin/sh
# Exercises install.sh against a fake local release: install, upgrade, a path
# that needs quoting, checksum mismatch, missing platform, unsupported OS.
# Usage: sh scripts/test-install.sh   (needs python3; runs every case under each
# of dash, bash and sh that is installed, with curl and, if present, wget)
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
installer="$root/install.sh"
work="$(mktemp -d)"
server_pid=
cleanup() {
    [ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"

case "$(uname -s)" in Linux) os=linux ;; Darwin) os=macos ;; *) echo "unsupported test host" >&2; exit 1 ;; esac
case "$(uname -m)" in x86_64 | amd64) arch=x86_64 ;; aarch64 | arm64) arch=aarch64 ;; *) exit 1 ;; esac

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d ' ' -f 1; else shasum -a 256 "$1" | cut -d ' ' -f 1; fi; }

# A release v<version> under $work/releases/<version>: the "binary" reports
# its version and whether static/app sits beside the path it was run from.
make_release() {
    version="$1"
    dir="$work/releases/$version"
    pkg="$work/pkg/einfachllm-$version-$os-$arch"
    mkdir -p "$dir" "$pkg/static/app"
    echo '<!doctype html>' >"$pkg/static/app/index.html"
    cat >"$pkg/einfachllm" <<EOF
#!/bin/sh
here="\$(dirname "\$0")"
[ -f "\$here/static/app/index.html" ] && spa=spa-found || spa=spa-missing
echo "einfachllm $version \$spa args:\$*"
EOF
    chmod 644 "$pkg/einfachllm" # the installer must set the exec bit itself
    (cd "$work/pkg" && tar -czf "$dir/einfachllm-$version-$os-$arch.tar.gz" "einfachllm-$version-$os-$arch")
    printf '%s  %s\n' "$(sha "$dir/einfachllm-$version-$os-$arch.tar.gz")" "einfachllm-$version-$os-$arch.tar.gz" >"$dir/SHA256SUMS"
}

make_release 1.0.0
make_release 1.1.0
# Wrong checksum.
make_release 1.2.0
printf '%s  %s\n' 0000000000000000000000000000000000000000000000000000000000000000 "einfachllm-1.2.0-$os-$arch.tar.gz" >"$work/releases/1.2.0/SHA256SUMS"
# No archive for this platform.
mkdir -p "$work/releases/1.3.0"
printf '%s  %s\n' 1111111111111111111111111111111111111111111111111111111111111111 einfachllm-1.3.0-plan9-mips.tar.gz >"$work/releases/1.3.0/SHA256SUMS"

port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$work/releases" >/dev/null 2>&1 &
server_pid=$!
i=0
until curl -fsS -o /dev/null "http://127.0.0.1:$port/1.0.0/SHA256SUMS" 2>/dev/null; do
    i=$((i + 1)); [ $i -lt 50 ] || { echo "fake release server did not start" >&2; exit 1; }
    sleep 0.1
done
base="http://127.0.0.1:$port"

fail() { echo "FAIL [$label]: $*" >&2; exit 1; }

# Hide curl (to exercise wget) or fake uname via a PATH shim directory.
shim_dir="$work/shim"
mkdir -p "$shim_dir/nocurl" "$shim_dir/plan9"
for tool in /bin/* /usr/bin/*; do
    name="$(basename "$tool")"
    [ "$name" = curl ] || ln -sf "$tool" "$shim_dir/nocurl/$name" 2>/dev/null || true
done
printf '#!/bin/sh\necho Plan9\n' >"$shim_dir/plan9/uname"
chmod +x "$shim_dir/plan9/uname"

run_cases() {
    shell="$1" fetcher="$2"
    label="$shell/$fetcher"
    path="$PATH"
    [ "$fetcher" = curl ] || path="$shim_dir/nocurl"
    home="$work/home-$shell-$fetcher/it's here"
    mkdir -p "$home"
    inst="$home/share" bin="$home/bin"
    out="$work/out"

    # Fresh install, flags after `sh -s --` as in the documented one-liner.
    PATH="$path" EINFACHLLM_DOWNLOAD_URL="$base/1.0.0" "$shell" -s -- --version 1.0.0 \
        --install-dir "$inst" --bin-dir "$bin" <"$installer" >"$out" 2>&1 || { cat "$out"; fail "install 1.0.0"; }
    [ "$("$bin/einfachllm" serve --no-browser)" = "einfachllm 1.0.0 spa-found args:serve --no-browser" ] ||
        fail "launcher output: $("$bin/einfachllm" serve --no-browser)"
    grep -q 'is not on your PATH' "$out" || fail "PATH hint missing"

    # Upgrade via environment variables; the old release is removed.
    PATH="$path" EINFACHLLM_VERSION=v1.1.0 EINFACHLLM_DOWNLOAD_URL="$base/1.1.0/" \
        EINFACHLLM_INSTALL_DIR="$inst" EINFACHLLM_BIN_DIR="$bin" "$shell" "$installer" >"$out" 2>&1 ||
        { cat "$out"; fail "upgrade to 1.1.0"; }
    [ "$("$bin/einfachllm")" = "einfachllm 1.1.0 spa-found args:" ] || fail "upgrade launcher"
    [ ! -e "$inst/einfachllm-1.0.0" ] || fail "old release left behind"
    [ -d "$inst/einfachllm-1.1.0" ] || fail "new release missing"

    # Checksum mismatch: fails and leaves the installed release untouched.
    if PATH="$path" EINFACHLLM_DOWNLOAD_URL="$base/1.2.0" "$shell" "$installer" --version 1.2.0 \
        --install-dir "$inst" --bin-dir "$bin" >"$out" 2>&1; then fail "checksum mismatch accepted"; fi
    grep -q 'checksum mismatch' "$out" || { cat "$out"; fail "checksum message"; }
    [ ! -e "$inst/einfachllm-1.2.0" ] && [ "$("$bin/einfachllm")" = "einfachllm 1.1.0 spa-found args:" ] ||
        fail "mismatch changed the install"

    # No archive for this platform: lists what the release has.
    if PATH="$path" EINFACHLLM_DOWNLOAD_URL="$base/1.3.0" "$shell" "$installer" --version 1.3.0 \
        --install-dir "$inst" --bin-dir "$bin" >"$out" 2>&1; then fail "missing platform accepted"; fi
    if ! grep -q "has no archive for $os-$arch" "$out" || ! grep -q 'einfachllm-1.3.0-plan9-mips.tar.gz' "$out"; then
        cat "$out"; fail "missing platform message"
    fi

    # A download base without a version is refused before any download.
    if PATH="$path" EINFACHLLM_DOWNLOAD_URL="$base/1.0.0" "$shell" "$installer" \
        --install-dir "$inst" --bin-dir "$bin" >"$out" 2>&1; then fail "versionless mirror accepted"; fi
    grep -q 'needs an explicit version' "$out" || { cat "$out"; fail "versionless message"; }

    # Unknown flag.
    if "$shell" "$installer" --bogus >"$out" 2>&1; then fail "unknown flag accepted"; fi
    grep -q 'unknown option: --bogus' "$out" || fail "unknown flag message"

    echo "ok  $label"
}

ran=0
for shell in dash bash sh; do
    command -v "$shell" >/dev/null 2>&1 || continue
    run_cases "$shell" curl
    if command -v wget >/dev/null 2>&1; then run_cases "$shell" wget; fi
    ran=1
done
[ $ran = 1 ] || { echo "no shell found" >&2; exit 1; }

# Unsupported OS (shell-independent).
label=unsupported-os
if PATH="$shim_dir/plan9:$PATH" sh "$installer" >"$work/out" 2>&1; then fail "Plan9 accepted"; fi
grep -q 'unsupported operating system: Plan9' "$work/out" || { cat "$work/out"; fail "unsupported OS message"; }
echo "ok  $label"
echo "all install.sh cases passed"
