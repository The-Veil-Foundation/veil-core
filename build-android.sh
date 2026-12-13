#!/usr/bin/env bash
set -euo pipefail

OUT=${1:?jniLibs dir}
[[ "$OUT" = /* ]] || OUT="$PWD/$OUT"
IFS=, read -ra ABIS <<< "${2:-arm64-v8a}"
case "$(uname -s)" in
  Darwin) HOST=darwin-x86_64; SDK_DEFAULT=$HOME/Library/Android/sdk ;;
  Linux) HOST=linux-x86_64; SDK_DEFAULT=$HOME/Android/Sdk ;;
  *) echo "unsupported build host $(uname -s)" >&2; exit 1 ;;
esac
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$SDK_DEFAULT}}
NDK=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-$SDK/ndk/30.0.16248370}}
API=${API:-24}
TC="$NDK/toolchains/llvm/prebuilt/$HOST/bin"
FLAGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,--icf=all -C link-arg=-Wl,--pack-dyn-relocs=android"
NIGHTLY=${RYNET_NIGHTLY:-nightly}
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"

cargo_cmd=(cargo)
args=(build --locked --release -p rv-android --features plugins)
if rustup run "$NIGHTLY" rustc --print sysroot >/dev/null 2>&1 \
    && [ -d "$(rustup run "$NIGHTLY" rustc --print sysroot)/lib/rustlib/src/rust/library" ]; then
  FLAGS+=" -Zlocation-detail=none -C force-unwind-tables=no -Zunstable-options -Cpanic=immediate-abort"
  cargo_cmd+=("+$NIGHTLY")
  args+=(-Zbuild-std=std,panic_abort)
fi

targets=()
for abi in "${ABIS[@]}"; do
  case "$abi" in
    arm64-v8a) target=aarch64-linux-android; clang=aarch64-linux-android ;;
    armeabi-v7a) target=armv7-linux-androideabi; clang=armv7a-linux-androideabi ;;
    x86_64) target=x86_64-linux-android; clang=x86_64-linux-android ;;
    *) echo "unknown ABI $abi" >&2; exit 1 ;;
  esac
  compiler="$TC/$clang$API-clang"
  [[ -x "$compiler" ]] || { echo "Missing Android NDK compiler: $compiler" >&2; exit 1; }
  key=$(printf %s "$target" | tr 'a-z-' 'A-Z_')
  lower=$(printf %s "$target" | tr '-' '_')
  export "CC_$lower=$compiler" "AR_$lower=$TC/llvm-ar"
  export "CARGO_TARGET_${key}_LINKER=$compiler" "CARGO_TARGET_${key}_RUSTFLAGS=$FLAGS"
  targets+=("$target")
  args+=(--target "$target")
done

"${cargo_cmd[@]}" "${args[@]}"
for i in "${!ABIS[@]}"; do
  dest="$OUT/${ABIS[i]}"
  mkdir -p "$dest"
  cp "${CARGO_TARGET_DIR:-target}/${targets[i]}/release/librynet.so" "$dest/librynet.so"
done
