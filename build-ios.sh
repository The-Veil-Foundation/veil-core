#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$ROOT/target/VeilCore.xcframework}"
PROFILE="${VEIL_CORE_PROFILE:-release}"
MIN_IOS="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"

export IPHONEOS_DEPLOYMENT_TARGET="$MIN_IOS"

cd "$ROOT"

echo "Building rv-ios for aarch64-apple-ios ($PROFILE)..."
cargo build -p rv-ios --profile "$PROFILE" --target aarch64-apple-ios

echo "Building rv-ios for aarch64-apple-ios-sim ($PROFILE)..."
cargo build -p rv-ios --profile "$PROFILE" --target aarch64-apple-ios-sim

PROFILE_DIR="$PROFILE"
if [ "$PROFILE" = "dev" ]; then
    PROFILE_DIR="debug"
fi

DEV_LIB="$ROOT/target/aarch64-apple-ios/$PROFILE_DIR/librvcore.a"
SIM_LIB="$ROOT/target/aarch64-apple-ios-sim/$PROFILE_DIR/librvcore.a"
HEADERS="$ROOT/rv-ios/include"

rm -rf "$OUT"
mkdir -p "$(dirname "$OUT")"

xcodebuild -create-xcframework \
    -library "$DEV_LIB" -headers "$HEADERS" \
    -library "$SIM_LIB" -headers "$HEADERS" \
    -output "$OUT"

echo "Built $OUT"
