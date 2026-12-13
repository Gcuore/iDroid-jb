#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

set -eu
cd "$(dirname "$0")/.."
O=build/guest-anisette
mkdir -p "$O"
xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -dynamiclib -O2 -Wall -fobjc-arc \
  -framework Foundation -framework Security -lobjc \
  -install_name /usr/libexec/libidroid-anisette.dylib \
  guest/anisette/idroid-anisette.m -o "$O/libidroid-anisette.dylib"
codesign -f -s - "$O/libidroid-anisette.dylib"
