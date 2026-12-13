#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

set -eu
cd "$(dirname "$0")/.."
O=build/guest-location
mkdir -p "$O"
xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -O1 -Wall -fobjc-arc \
  -framework Foundation -framework CoreLocation \
  guest/location/idroid-locationd.m -o "$O/idroid-locationd"
codesign -f -s - --entitlements guest/location/idroid-locationd.entitlements "$O/idroid-locationd"
