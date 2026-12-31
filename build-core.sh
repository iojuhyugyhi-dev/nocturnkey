#!/bin/sh
# Builds the encryption engine and packs it for Xcode.
# Needs Rust (https://rustup.rs) and the three targets below. Works on a Mac or on Linux.
set -eu
cd "$(dirname "$0")/core"
export IPHONEOS_DEPLOYMENT_TARGET=26.0
OUT=${CARGO_TARGET_DIR:-target}
for t in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
    rustup target add "$t"
    cargo rustc --locked --lib --release --crate-type staticlib --target "$t" --target-dir "$OUT"
done
python3 ../pack-xcframework.py "$OUT" ../app/VantakeyCore.xcframework
