#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

set -eu
cd "$(dirname "$0")/.."
O=build/guest-prefloader
mkdir -p "$O"
xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -dynamiclib -O2 -Wall -fobjc-arc \
  -framework Foundation -framework UIKit -framework CoreGraphics -framework QuartzCore -lobjc \
  -install_name /usr/libexec/libidroid-prefloader.dylib \
  guest/prefloader/idroid-prefloader.m -o "$O/libidroid-prefloader.dylib"
codesign -f -s - "$O/libidroid-prefloader.dylib"
