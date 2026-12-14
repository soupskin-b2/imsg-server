#!/usr/bin/env bash
# Cross-compiles `crates/imsg-android` (`libimsg_core.so`) for the Sonim XP3800
# (armv7-linux-androideabi, Android 8.1 / API 27) and strips debug symbols.
#
# Usage:
#   ANDROID_NDK_ROOT=/path/to/ndk bash scripts/build-android.sh [output_so_path]
#
# Optional: pass a destination path (e.g. ../wave_packages/mods/messages/build/native/arm/libimsg_core.so)
# to copy the stripped library directly into a wave_packages build tree.
set -euo pipefail
cd "$(dirname "$0")/.."

NDK="${ANDROID_NDK_ROOT:-${ANDROID_NDK_HOME:-}}"
if [ -z "$NDK" ]; then
    echo "error: set ANDROID_NDK_ROOT (or ANDROID_NDK_HOME) to an Android NDK directory" >&2
    exit 1
fi

API="${ANDROID_API:-27}"
TARGET="armv7-linux-androideabi"

# Detect NDK host prebuilt directory (linux-x86_64, darwin-x86_64, windows-x86_64)
HOST_TAG=""
for cand in linux-x86_64 darwin-x86_64 darwin-arm64 windows-x86_64; do
    if [ -d "$NDK/toolchains/llvm/prebuilt/$cand/bin" ]; then
        HOST_TAG="$cand"
        break
    fi
done
if [ -z "$HOST_TAG" ]; then
    echo "error: could not locate LLVM prebuilt toolchain under $NDK" >&2
    exit 1
fi

LLVM_BIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
EXE=""
CMD=""
if [ "$HOST_TAG" = "windows-x86_64" ]; then
    EXE=".exe"
    CMD=".cmd"
    export MSYS2_ENV_CONV_EXCL="PERL5LIB"
    [ -d "$NDK/prebuilt/windows-x86_64/bin" ] && export PATH="$NDK/prebuilt/windows-x86_64/bin:$PATH"
fi

export ANDROID_NDK_ROOT="$NDK"
export ANDROID_NDK_HOME="$NDK"
export PATH="$LLVM_BIN:$PATH"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$LLVM_BIN/armv7a-linux-androideabi${API}-clang${CMD}"
export CC_armv7_linux_androideabi="$LLVM_BIN/clang${EXE}"
export CFLAGS_armv7_linux_androideabi="--target=armv7a-linux-androideabi${API}"
export CXX_armv7_linux_androideabi="$LLVM_BIN/clang++${EXE}"
export CXXFLAGS_armv7_linux_androideabi="--target=armv7a-linux-androideabi${API}"
export AR_armv7_linux_androideabi="$LLVM_BIN/llvm-ar${EXE}"
export RANLIB_armv7_linux_androideabi="$LLVM_BIN/llvm-ranlib${EXE}"

# Ensure vendored OpenSSL builds for ARMv7 rather than picking up host OpenSSL.
unset OPENSSL_DIR OPENSSL_NO_VENDOR OPENSSL_STATIC || true

rustup target list --installed | grep -qx "$TARGET" || rustup target add "$TARGET"

cargo build --release -j "${CARGO_BUILD_JOBS:-4}" -p imsg-android --target "$TARGET"

SRC="target/$TARGET/release/libimsg_core.so"
OUT="${1:-target/$TARGET/release/libimsg_core.stripped.so}"
mkdir -p "$(dirname "$OUT")"
cp "$SRC" "$OUT"
"$LLVM_BIN/llvm-strip${EXE}" --strip-unneeded "$OUT"
ls -lh "$OUT"
echo "Built stripped ARMv7 library: $OUT"
