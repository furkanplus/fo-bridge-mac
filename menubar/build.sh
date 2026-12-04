#!/bin/bash
# Build FoBridge.app with plain swiftc (no Xcode project needed; Command Line Tools are enough).
#   FOBRIDGE_SIGN_IDENTITY="My Code Signing Cert" menubar/build.sh   # optional stable signing
#   FOBRIDGE_BUNDLE_ID=com.example.fobridge                           # optional bundle id
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"
APP="$ROOT/build/FoBridge.app"
ARCH="$(uname -m)"   # arm64 or x86_64
TARGET="$ARCH-apple-macos14.0"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
swiftc -O -swift-version 5 -parse-as-library -target "$TARGET" \
  -o "$APP/Contents/MacOS/FoBridge" Sources/*.swift
swiftc -O -swift-version 5 -target "$TARGET" -o "$APP/Contents/MacOS/fobridge-ek" helper/ek.swift
cp Info.plist "$APP/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Add :FoBridgeRoot string $ROOT" "$APP/Contents/Info.plist"
[ -n "${FOBRIDGE_BUNDLE_ID:-}" ] && /usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $FOBRIDGE_BUNDLE_ID" "$APP/Contents/Info.plist"

# Signing. Ad-hoc works, but macOS ties permission grants (Microphone, Screen Recording, ...)
# to the signature, so an ad-hoc rebuild asks for them again. A stable identity avoids that.
ID="${FOBRIDGE_SIGN_IDENTITY:-}"
if [ -n "$ID" ] && security find-identity -p codesigning | grep -q "$ID"; then
  BID=$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$APP/Contents/Info.plist")
  LEAF=$(security find-certificate -c "$ID" -Z | awk '/SHA-1 hash:/{print $3; exit}')
  codesign --force --deep -s "$ID" \
    -r="designated => identifier \"$BID\" and certificate leaf = H\"$LEAF\"" \
    --entitlements FoBridge.entitlements "$APP"
else
  [ -n "$ID" ] && echo "WARN: signing identity '$ID' not found; signing ad hoc"
  codesign --force --deep -s - --entitlements FoBridge.entitlements "$APP"
fi
echo "Built $APP"
