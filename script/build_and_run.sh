#!/bin/bash
set -euo pipefail
MODE="${1:-run}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_BUNDLE="$ROOT_DIR/dist/UE Key Finder.app"
cd "$ROOT_DIR"
if [[ "$MODE" != "--build-only" ]]; then
    pkill -x UEKeyFinder >/dev/null 2>&1 || true
fi
cargo build --release --locked
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"
xcrun swiftc -module-cache-path "$ROOT_DIR/target/swift-module-cache" -O -parse-as-library -target arm64-apple-macosx14.0 \
    macOS/App/*.swift macOS/Models/*.swift macOS/Services/*.swift macOS/Views/*.swift \
    -o "$APP_BUNDLE/Contents/MacOS/UEKeyFinder"
cp target/release/wuwa-keyfinder "$APP_BUNDLE/Contents/Resources/wuwa-keyfinder"
cp LICENSE THIRD_PARTY_NOTICES.md "$APP_BUNDLE/Contents/Resources/"
cp -R licenses "$APP_BUNDLE/Contents/Resources/"
cat > "$APP_BUNDLE/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>UEKeyFinder</string>
<key>CFBundleIdentifier</key><string>local.tools.uekeyfinder</string>
<key>CFBundleName</key><string>UE Key Finder</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.4.0</string>
<key>CFBundleVersion</key><string>4</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSPrincipalClass</key><string>NSApplication</string>
</dict></plist>
PLIST
codesign --force --sign - "$APP_BUNDLE/Contents/Resources/wuwa-keyfinder"
codesign --force --sign - "$APP_BUNDLE"
case "$MODE" in
    --build-only) ;;
    run) /usr/bin/open -n "$APP_BUNDLE" ;;
    --debug) lldb -- "$APP_BUNDLE/Contents/MacOS/UEKeyFinder" ;;
    --logs|--telemetry)
        /usr/bin/open -n "$APP_BUNDLE"
        /usr/bin/log stream --info --style compact --predicate 'process == "UEKeyFinder"' ;;
    --verify)
        /usr/bin/open -n "$APP_BUNDLE"
        sleep 1
        pgrep -x UEKeyFinder >/dev/null ;;
    *) echo 'Usage: build_and_run.sh [--build-only|--debug|--logs|--telemetry|--verify]' >&2; exit 2 ;;
esac
