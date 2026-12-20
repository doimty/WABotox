#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
THEOS=${THEOS:-"$HOME/workspace/work/lx/theos"}
CLANG="$THEOS/toolchain/linux/iphone/bin/clang"
SDK="$THEOS/sdks/iPhoneOS16.5.sdk"
LDID="$THEOS/toolchain/linux/iphone/bin/ldid"
BIN_DIR="$THEOS/toolchain/linux/iphone/bin"

if [ "$#" -gt 0 ]; then
    OUTPUT=$1
else
    OUTPUT="$HOME/workspace/your_files/MuseSFCompat.dylib"
fi

case "$OUTPUT" in
    */*) OUTPUT_DIR=${OUTPUT%/*} ;;
    *) OUTPUT_DIR=. ;;
esac
mkdir -p "$OUTPUT_DIR"

LIPO="$BIN_DIR/lipo"
if [ ! -x "$LIPO" ]; then
    LIPO="$BIN_DIR/llvm-lipo"
fi

for ARCH in arm64 arm64e; do
    "$CLANG" \
        -target "$ARCH-apple-ios15.0" \
        -arch "$ARCH" \
        -isysroot "$SDK" \
        -miphoneos-version-min=15.0 \
        -fobjc-arc \
        -O2 \
        -dynamiclib \
        -framework Foundation \
        -framework UIKit \
        -install_name @rpath/MuseSFCompat.dylib \
        -o "/tmp/MuseSFCompat-$ARCH.dylib" \
        "$SCRIPT_DIR/MuseSFCompat.m"
done

"$LIPO" -create \
    /tmp/MuseSFCompat-arm64.dylib \
    /tmp/MuseSFCompat-arm64e.dylib \
    -output "$OUTPUT"

if [ -x "$LDID" ]; then
    "$LDID" -S "$OUTPUT"
fi

echo "output: $OUTPUT"
echo "file: $(file "$OUTPUT")"
if command -v sha256sum >/dev/null 2>&1; then
    SIZE=$(wc -c < "$OUTPUT")
    HASH=$(sha256sum "$OUTPUT")
else
    SIZE=$(wc -c < "$OUTPUT")
    HASH=$(shasum -a 256 "$OUTPUT")
fi
echo "size: $SIZE bytes"
echo "sha256: $HASH"
