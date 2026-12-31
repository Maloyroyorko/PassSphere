#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
test "$(uname -s)" = Darwin || { echo "Safari packaging requires macOS and Xcode."; exit 1; }
if xcrun --find safari-web-extension-packager >/dev/null 2>&1; then
  tool=safari-web-extension-packager
else
  tool=safari-web-extension-converter
fi
npm run build:extensions
mkdir -p dist/safari
xcrun "$tool" dist/chromium --project-location dist/safari --app-name PassSphere --bundle-identifier com.passsphere.safari --swift --macos-only --copy-resources --no-open --no-prompt --force
test -n "$(find dist/safari -name '*.xcodeproj' -print -quit)"
