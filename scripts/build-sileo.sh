#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# Prepares the rootless Procursus bootstrap (dpkg, apt, coreutils, dash/bash, tar, zstd,
# etc.) together with Sileo (org.coolstar.sileo) into build/guest-sileo/jb.tar.gz so
# scripts/build-apk.sh bundles it in the APK and GuestFiles.java extracts it into
# /private/var/jb preserving symlinks and permissions.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOOTSTRAP_URL="${PROCURSUS_BOOTSTRAP_URL:-https://apt.procurs.us/bootstraps/1900/bootstrap-iphoneos-arm64.tar.zst}"
SILEO_URL="${SILEO_DEB_URL:-https://github.com/Sileo/Sileo/releases/download/2.5.1/org.coolstar.sileo_2.5.1_iphoneos-arm64.deb}"

CACHE="$REPO/work/cache/sileo"
OUT="$REPO/build/guest-sileo"
STAGE="$OUT/stage"

mkdir -p "$CACHE" "$OUT"
rm -rf "$STAGE"
mkdir -p "$STAGE"

BOOTSTRAP_ZST="$CACHE/bootstrap-iphoneos-arm64.tar.zst"
SILEO_DEB="$CACHE/org.coolstar.sileo_iphoneos-arm64.deb"

if [ ! -f "$BOOTSTRAP_ZST" ]; then
    echo "build-sileo.sh: downloading Procursus rootless bootstrap..."
    curl -fSL --retry 3 "$BOOTSTRAP_URL" -o "$BOOTSTRAP_ZST.part"
    mv "$BOOTSTRAP_ZST.part" "$BOOTSTRAP_ZST"
fi

if [ ! -f "$SILEO_DEB" ]; then
    echo "build-sileo.sh: downloading Sileo rootless package..."
    curl -fSL --retry 3 "$SILEO_URL" -o "$SILEO_DEB.part"
    mv "$SILEO_DEB.part" "$SILEO_DEB"
fi

if ! command -v zstd >/dev/null 2>&1; then
    if command -v brew >/dev/null 2>&1; then
        brew install zstd
    else
        echo "build-sileo.sh: zstd is required to unpack $BOOTSTRAP_ZST" >&2
        exit 1
    fi
fi

# 1. Unpack Procursus bootstrap (contains ./var/jb/...).
zstd -dc "$BOOTSTRAP_ZST" | tar -xf - -C "$STAGE"

# 2. Unpack Sileo .deb data and control archives using portable ar + tar.
DEB_TMP="$STAGE/.sileo-deb"
mkdir -p "$DEB_TMP/control"
(cd "$DEB_TMP" && ar x "$SILEO_DEB")
DATA_TAR="$(ls "$DEB_TMP"/data.tar.* | head -1)"
CTRL_TAR="$(ls "$DEB_TMP"/control.tar.* | head -1)"
tar -xf "$DATA_TAR" -C "$STAGE"
tar -xf "$CTRL_TAR" -C "$DEB_TMP/control"

# Normalize prefix: accept either stage/var/jb or stage/private/var/jb.
if [ -d "$STAGE/private/var/jb" ] && [ ! -d "$STAGE/var/jb" ]; then
    mkdir -p "$STAGE/var"
    mv "$STAGE/private/var/jb" "$STAGE/var/jb"
fi
JB="$STAGE/var/jb"
[ -d "$JB" ] || { echo "build-sileo.sh: unpacked bootstrap missing var/jb" >&2; exit 1; }
[ -d "$JB/Applications/Sileo.app" ] || { echo "build-sileo.sh: Sileo.app missing after unpack" >&2; exit 1; }

# 3. Record org.coolstar.sileo in dpkg's status & info databases so apt/dpkg know it is installed.
DPKG_DIR="$JB/Library/dpkg"
mkdir -p "$DPKG_DIR/info" "$DPKG_DIR/updates" "$DPKG_DIR/triggers"
tar -tf "$DATA_TAR" | sed 's|^\./|/|; s|/$||' | grep -v '^$' > "$DPKG_DIR/info/org.coolstar.sileo.list"
if [ -f "$DPKG_DIR/status" ] && ! grep -q '^Package: org\.coolstar\.sileo$' "$DPKG_DIR/status"; then
    {
        echo ""
        awk '
            /^Package:/ { print; print "Status: install ok installed"; next }
            { print }
        ' "$DEB_TMP/control/control"
        echo ""
    } >> "$DPKG_DIR/status"
fi

# 3b. Record virtual system packages expected by Procursus/Chariz/Havoc dependencies.
if [ -f "$DPKG_DIR/status" ]; then
    append_virtual_pkg() {
        local pkg="$1" ver="$2" desc="$3"
        if ! grep -qxF "Package: ${pkg}" "$DPKG_DIR/status"; then
            printf '\nPackage: %s\nStatus: install ok installed\nPriority: required\nSection: System\nMaintainer: iDroid\nArchitecture: iphoneos-arm64\nVersion: %s\nDescription: %s\n' \
                "$pkg" "$ver" "$desc" >> "$DPKG_DIR/status"
        fi
    }
    append_virtual_pkg "firmware" "27.2.1" "Virtual iOS firmware version package"
    append_virtual_pkg "cy+os.ios" "27.2.1" "Virtual iOS operating system package"
    append_virtual_pkg "cy+cpu.arm64" "0" "Virtual arm64 CPU architecture package"
    append_virtual_pkg "org.swift.libswift" "5.0" "Virtual Swift runtime package"
    append_virtual_pkg "libkrw0-plugin" "1.0" "Virtual libkrw plugin placeholder"
fi

# 4. Ensure default rootless APT sources include Procursus and Chariz/Havoc if absent.
APT_SOURCES_D="$JB/etc/apt/sources.list.d"
mkdir -p "$APT_SOURCES_D"
if [ ! -f "$APT_SOURCES_D/procursus.sources" ]; then
    cat > "$APT_SOURCES_D/procursus.sources" << 'EOF'
Types: deb
URIs: https://apt.procurs.us/
Suites: 1900
Components: main
EOF
fi
if [ ! -f "$APT_SOURCES_D/sileo.sources" ]; then
    cat > "$APT_SOURCES_D/sileo.sources" << 'EOF'
Types: deb
URIs: https://repo.chariz.com/
Suites: ./
Components:

Types: deb
URIs: https://havoc.app/
Suites: ./
Components:

Types: deb
URIs: https://ellekit.space/
Suites: ./
Components:

Types: deb
URIs: https://dhinakg.github.io/repo/
Suites: ./
Components:
EOF
fi

# 5. Ensure /var/jb/usr/bin/uicache wakes idroid-installd so newly installed GUI apps register.
mkdir -p "$JB/usr/bin"
if [ ! -e "$JB/usr/bin/uicache" ]; then
    cat > "$JB/usr/bin/uicache" << 'EOF'
#!/var/jb/bin/sh
if [ -p /private/var/mobile/Media/iDroidInbox/.wake ]; then
  printf '1' > /private/var/mobile/Media/iDroidInbox/.wake 2>/dev/null || true
fi
exit 0
EOF
    chmod 0755 "$JB/usr/bin/uicache"
fi

# 5a. Replace stock Procursus launchctl, sbreload, ldrestart, and reboot with iOS 27-compatible shims.
#     Stock Procursus launchctl links _launch_active_user_switch (removed on iOS 27), and stock
#     sbreload/ldrestart/reboot fail on iOS 27 xpc_pipe_routine / launchd, leaving Sileo stuck on
#     its black transition screen after installing tweaks like Choicy. Hold and epoch-pin launchctl
#     so apt upgrades do not overwrite the shim.
cat > "$JB/usr/bin/sbreload" << 'EOF'
#!/var/jb/bin/sh
export PATH="/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:$PATH"
kill_proc() {
  name="$1"
  hit=0
  if command -v killall >/dev/null 2>&1; then
    killall -9 "$name" 2>/dev/null && hit=1 || true
  fi
  if [ "$hit" = "0" ] && command -v pkill >/dev/null 2>&1; then
    pkill -9 -x "$name" 2>/dev/null && hit=1 || true
  fi
  if [ "$hit" = "0" ]; then
    for pid in $(ps -ax -o pid=,comm= 2>/dev/null | awk -v n="$name" '$2 == n || $2 ~ ("/" n "$") { print $1 }'); do
      kill -9 "$pid" 2>/dev/null || true
    done
  fi
}
kill_proc SpringBoard
exit 0
EOF
chmod 0755 "$JB/usr/bin/sbreload"

cat > "$JB/usr/bin/ldrestart" << 'EOF'
#!/var/jb/bin/sh
export PATH="/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:$PATH"
kill_proc() {
  name="$1"
  hit=0
  if command -v killall >/dev/null 2>&1; then
    killall -9 "$name" 2>/dev/null && hit=1 || true
  fi
  if [ "$hit" = "0" ] && command -v pkill >/dev/null 2>&1; then
    pkill -9 -x "$name" 2>/dev/null && hit=1 || true
  fi
  if [ "$hit" = "0" ]; then
    for pid in $(ps -ax -o pid=,comm= 2>/dev/null | awk -v n="$name" '$2 == n || $2 ~ ("/" n "$") { print $1 }'); do
      kill -9 "$pid" 2>/dev/null || true
    done
  fi
}
kill_proc Preferences
kill_proc SpringBoard
kill_proc Sileo
exit 0
EOF
chmod 0755 "$JB/usr/bin/ldrestart"
mkdir -p "$JB/sbin"
cp "$JB/usr/bin/ldrestart" "$JB/sbin/reboot"
chmod 0755 "$JB/sbin/reboot"

cat > "$JB/usr/bin/launchctl" << 'EOF'
#!/var/jb/bin/sh
export PATH="/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:$PATH"
case "${1:-}" in
  reboot)
    exec /var/jb/usr/bin/ldrestart
    ;;
  kickstart|stop)
    if printf '%s' "$*" | grep -qi "SpringBoard"; then
      exec /var/jb/usr/bin/sbreload
    fi
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
EOF
chmod 0755 "$JB/usr/bin/launchctl"
if [ -f "$DPKG_DIR/status" ]; then
    awk '
        BEGIN { in_launchctl = 0 }
        /^Package: launchctl$/ { in_launchctl = 1; print; next }
        /^Package: / { in_launchctl = 0; print; next }
        in_launchctl && /^Status: install ok installed$/ { print "Status: hold ok installed"; next }
        in_launchctl && /^Version: / { print "Version: 99:1.2.0-idroid"; next }
        { print }
    ' "$DPKG_DIR/status" > "$DPKG_DIR/status.tmp" && mv "$DPKG_DIR/status.tmp" "$DPKG_DIR/status"
fi

# 5b. Pre-create APT / Sileo state directories. Keep dpkg and APT config directories
#     root-owned (0755); privileged package operations run through the peer-authenticated
#     idroid-installd service (guest/installer/idroid-pkgclient.c). Only Sileo's unprivileged
#     Swift repo-index cache (sileolists) and /var/jb/tmp are writable by mobile.
for d in var/lib/apt/lists/partial var/lib/apt/sileolists/partial var/cache/apt/archives/partial var/log/apt tmp; do
    mkdir -p "$JB/$d"
done
chmod 0755 "$JB/var/lib/apt" "$JB/var/lib/apt/lists" "$JB/var/lib/apt/lists/partial" \
           "$JB/var/cache/apt" "$JB/var/cache/apt/archives" "$JB/var/cache/apt/archives/partial" \
           "$JB/var/log/apt" "$JB/etc/apt/sources.list.d" "$JB/Library/dpkg" \
           "$JB/Library/dpkg/info" "$JB/Library/dpkg/updates" "$JB/Library/dpkg/triggers" 2>/dev/null || true
chmod 0777 "$JB/var/lib/apt/sileolists" "$JB/var/lib/apt/sileolists/partial" "$JB/tmp" 2>/dev/null || true

# Mark as Dopamine-compatible rootless Procursus so Sileo resolves mv/cp/rm/ln/mkdir/chmod
# under /var/jb/usr/bin instead of falling back to nonexistent /bin/* paths.
touch "$JB/.installed_dopamine"
chmod 0644 "$JB/.installed_dopamine" 2>/dev/null || true
chmod 0644 "$APT_SOURCES_D"/*.sources 2>/dev/null || true

# 6. On macOS, ensure Sileo's main binary carries ad-hoc XML+DER signature if unsigned.
if [ "$(uname -s)" = "Darwin" ] && command -v codesign >/dev/null 2>&1; then
    SILEO_BIN="$JB/Applications/Sileo.app/Sileo"
    if [ -f "$SILEO_BIN" ]; then
        codesign --force --sign - --generate-entitlement-der "$SILEO_BIN" 2>/dev/null || true
    fi
fi

rm -rf "$DEB_TMP"

# 7. Pack var/jb contents into build/guest-sileo/jb.tar.gz using POSIX ustar/PAX tar.
COPYFILE_DISABLE=1 tar -cf - -C "$JB" . | gzip -n > "$OUT/jb.tar.gz.part"
mv "$OUT/jb.tar.gz.part" "$OUT/jb.tar.gz"
rm -rf "$STAGE"
ls -lh "$OUT/jb.tar.gz"
