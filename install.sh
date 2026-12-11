#!/bin/sh
# Install the irlume-passkey binary, udev rule, uhid module, and user service.
set -eu

REPO="sglkc/irlume-passkey"
PREFIX="${HOME}/.local"
SYSTEM_ROOT="/"
FROM_RELEASE=0
ENABLE_SERVICE=1
DO_ENABLE=1
MODPROBE=1

usage() {
    cat <<'EOF'
Usage: install.sh [options]

  --prefix DIR       directory that contains bin/ (default: ~/.local)
  --system-root DIR  prefix for /etc (default: /)
  --from-release     download the latest GitHub release instead of building
  --no-service       do not install the systemd user unit
  --no-enable        install the unit but do not start it
  --no-modprobe      do not load uhid or reload udev
  -h, --help         show this help

A checkout builds target/release/irlume-passkey. Anywhere else, the script
downloads the latest x86_64 release. Existing passkeys are not touched.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --prefix)
            PREFIX="${2:?--prefix needs a directory}"
            shift 2
            ;;
        --system-root)
            SYSTEM_ROOT="${2:?--system-root needs a directory}"
            shift 2
            ;;
        --from-release)
            FROM_RELEASE=1
            shift
            ;;
        --no-service)
            ENABLE_SERVICE=0
            DO_ENABLE=0
            shift
            ;;
        --no-enable)
            DO_ENABLE=0
            shift
            ;;
        --no-modprobe)
            MODPROBE=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$(uname -s)" != "Linux" ]; then
    echo "irlume-passkey only runs on Linux" >&2
    exit 1
fi

mkdir -p "$PREFIX" "$SYSTEM_ROOT"
PREFIX=$(CDPATH= cd -- "$PREFIX" && pwd)
SYSTEM_ROOT=$(CDPATH= cd -- "$SYSTEM_ROOT" && pwd)

run_root() {
    if [ "$(id -u)" -eq 0 ] || [ "$SYSTEM_ROOT" != "/" ]; then
        "$@"
    else
        sudo "$@"
    fi
}

install_file() {
    src=$1
    dest=$2
    mode=$3
    if [ -f "$dest" ] && cmp -s "$src" "$dest"; then
        return 0
    fi
    run_root install -d -m 755 "$(dirname "$dest")"
    run_root install -m "$mode" "$src" "$dest"
}

SCRIPT_DIR=""
if [ -f "$0" ]; then
    dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    if [ -f "$dir/Cargo.toml" ] && [ -f "$dir/packaging/70-irlume-passkey.rules" ]; then
        SCRIPT_DIR=$dir
    fi
fi

tmp=""
unit_tmp=""
cleanup() {
    if [ -n "$tmp" ]; then
        rm -rf "$tmp"
    fi
    if [ -n "$unit_tmp" ]; then
        rm -f "$unit_tmp"
    fi
}
trap cleanup EXIT

if [ "$FROM_RELEASE" -eq 0 ] && [ -n "$SCRIPT_DIR" ]; then
    if ! command -v cargo >/dev/null 2>&1; then
        echo "cargo is not installed. Install Rust 1.80+ or re-run with --from-release" >&2
        exit 1
    fi
    echo "Building release binary"
    target_dir="${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}"
    (cd "$SCRIPT_DIR" && cargo build --release --locked)
    BIN="$target_dir/release/irlume-passkey"
    PACKAGING="$SCRIPT_DIR/packaging"
else
    case "$(uname -m)" in
        x86_64) target="x86_64-unknown-linux-gnu" ;;
        *)
            echo "no release binary for $(uname -m). Clone https://github.com/${REPO} and run ./install.sh" >&2
            exit 1
            ;;
    esac
    if ! command -v curl >/dev/null 2>&1; then
        echo "curl is required to download the release" >&2
        exit 1
    fi
    asset="irlume-passkey-${target}.tar.gz"
    base="https://github.com/${REPO}/releases/latest/download"
    tmp=$(mktemp -d)
    echo "Downloading ${asset}"
    curl -fsSL -o "$tmp/$asset" "$base/$asset"
    curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt"
    digest=$(awk -v file="$asset" '$2 == file { print $1 }' "$tmp/checksums.txt")
    if [ -z "$digest" ]; then
        echo "checksums.txt has no entry for ${asset}" >&2
        exit 1
    fi
    echo "$digest  $asset" | (cd "$tmp" && sha256sum -c -)
    tar -xzf "$tmp/$asset" -C "$tmp"
    BIN="$tmp/irlume-passkey-${target}/irlume-passkey"
    PACKAGING="$tmp/irlume-passkey-${target}/packaging"
fi

if [ ! -x "$BIN" ] && [ ! -f "$BIN" ]; then
    echo "binary not found at $BIN" >&2
    exit 1
fi
for name in 70-irlume-passkey.rules irlume-passkey.conf irlume-passkey.service; do
    if [ ! -f "$PACKAGING/$name" ]; then
        echo "missing $PACKAGING/$name" >&2
        exit 1
    fi
done

install -d -m 755 "$PREFIX/bin"
install -m 755 "$BIN" "$PREFIX/bin/irlume-passkey"

install_file "$PACKAGING/70-irlume-passkey.rules" \
    "$SYSTEM_ROOT/etc/udev/rules.d/70-irlume-passkey.rules" 644
install_file "$PACKAGING/irlume-passkey.conf" \
    "$SYSTEM_ROOT/etc/modules-load.d/irlume-passkey.conf" 644

if [ "$MODPROBE" -eq 1 ] && [ "$SYSTEM_ROOT" = "/" ]; then
    if [ ! -d /sys/module/uhid ] || [ ! -w /dev/uhid ]; then
        run_root modprobe uhid
        run_root udevadm control --reload-rules
        run_root udevadm trigger --settle --action=change --name-match=uhid
    fi
fi

if [ "$ENABLE_SERVICE" -eq 1 ]; then
    config_home="${XDG_CONFIG_HOME:-$HOME/.config}"
    unit_dir="$config_home/systemd/user"
    install -d -m 755 "$unit_dir"
    unit_tmp=$(mktemp)
    if [ -d "$HOME/.local" ]; then
        home_local=$(CDPATH= cd -- "$HOME/.local" && pwd)
    else
        home_local="$HOME/.local"
    fi
    if [ "$PREFIX" = "$home_local" ]; then
        cp "$PACKAGING/irlume-passkey.service" "$unit_tmp"
    else
        sed "s#%h/.local/bin/irlume-passkey#${PREFIX}/bin/irlume-passkey#g" \
            "$PACKAGING/irlume-passkey.service" > "$unit_tmp"
    fi
    install -m 644 "$unit_tmp" "$unit_dir/irlume-passkey.service"
    rm -f "$unit_tmp"
    unit_tmp=""
    if [ "$DO_ENABLE" -eq 1 ]; then
        if [ -z "${XDG_RUNTIME_DIR:-}" ] || ! command -v systemctl >/dev/null 2>&1; then
            echo "No systemd user session. Start it with: $PREFIX/bin/irlume-passkey run" >&2
            exit 1
        fi
        systemctl --user daemon-reload
        systemctl --user enable irlume-passkey.service
        systemctl --user restart irlume-passkey.service
    fi
fi

echo "Installed $PREFIX/bin/irlume-passkey"

if [ "$SYSTEM_ROOT" = "/" ]; then
    "$PREFIX/bin/irlume-passkey" status
    if [ ! -w /dev/uhid ]; then
        echo "/dev/uhid is not writable. Log in again after the udev rule is installed." >&2
        exit 1
    fi
fi
