#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

ARCH="$(uname -m)"
export RUSTFLAGS="--remap-path-prefix=${ROOT}=."

cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --release --locked
./target/release/xenolink --help
./target/release/xenolink demo > /dev/null

# Freeze the desktop and its worker together. The CLI remains separately usable.
mkdir -p dist
STAGE="$(mktemp -d "$ROOT/target/macos-stage.XXXXXX")"
cleanup() {
  case "$STAGE" in
    "$ROOT"/target/macos-stage.??????) rm -rf -- "$STAGE" ;;
  esac
}
trap cleanup EXIT
APP="$STAGE/xenolink-macos-$ARCH"
mkdir -p "$APP/assets"
cp target/release/xenolink target/engine.exe
ICON=()
if [ -f assets/xenolink.icns ]; then
  ICON=(--icon assets/xenolink.icns)
fi
python -m PyInstaller --noconfirm --onefile --windowed --noupx --name XenoLink \
  "${ICON[@]}" \
  --distpath "$APP" --workpath target/pyi --specpath target \
  --add-data "$ROOT/assets:assets" --add-binary "$ROOT/target/engine.exe:." \
  --collect-all hdf5plugin --log-level WARN src/windows.py
if [ ! -e "$APP/XenoLink" ] && [ ! -d "$APP/XenoLink.app" ]; then
  echo "PyInstaller did not produce XenoLink" >&2
  exit 1
fi
cp target/release/xenolink "$APP/xenolink"
cp assets/mark.png assets/mark.svg "$APP/assets/"
cp README.md LICENSE update_check.py "$APP/"
python tools/notices.py
cp dist/ThirdPartyNotices.txt "$APP/"
if [ -f "$APP/XenoLink" ]; then
  chmod +x "$APP/XenoLink"
fi
chmod +x "$APP/xenolink"
tar -C "$STAGE" -czf "dist/xenolink-macos-$ARCH.tar.gz" "xenolink-macos-$ARCH"
