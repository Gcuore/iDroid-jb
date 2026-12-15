// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Opt-in Procursus rootless bootstrap and Sileo runtime management under {@code private/var/jb},
 * isolated from Android framework APIs so host unit tests can exercise extraction, upgrade
 * preservation, virtual package repair, and resumable tweak-directory migration directly.
 */
final class SileoBootstrap {
    static final String ENABLED = "sileo_enabled";
    static final String TWEAKS_ENABLED = "tweaks_enabled";
    static final String ASSET_ENTRY = "assets/sileo/jb.tar.gz";
    static final String EXTRACTING_MARKER = ".idroid_extracting";
    static final String ACTIVE_MARKER = "private/var/idroid/sileo-enabled";

    interface ModeSetter {
        void setMode(File f, int mode, boolean directory) throws IOException;
    }

    interface CleanupObserver {
        void beforeDelete(File target) throws IOException;
    }

    private SileoBootstrap() { }

    /**
     * Whether a completed Procursus rootless bootstrap exists in {@code root}. Returns false if a
     * first-time extraction was interrupted before completion ({@link #EXTRACTING_MARKER} present).
     */
    static boolean isInstalled(File root) {
        File jb = new File(root, "private/var/jb");
        if (new File(jb, EXTRACTING_MARKER).exists()) return false;
        return new File(jb, "Library/dpkg/status").isFile()
                || new File(jb, ".installed_dopamine").isFile();
    }

    /** Whether Sileo is active for the current boot of {@code root}. */
    static boolean isActiveForBoot(File root) {
        return new File(root, ACTIVE_MARKER).isFile();
    }

    static void installOrRefresh(File apkArchive, File root, boolean enabled) throws IOException {
        installOrRefresh(apkArchive, root, enabled, SileoBootstrap::setPosixMode);
    }

    /**
     * Installs the bundled rootless bootstrap on first opt-in, or refreshes only iDroid's
     * managed runtime shims when {@code private/var/jb} is already initialized so user-removed
     * packages, repositories, and even an uninstalled Sileo.app are never restored on upgrade.
     */
    static void installOrRefresh(File apkArchive, File root, boolean enabled, ModeSetter modes)
            throws IOException {
        File active = new File(root, ACTIVE_MARKER);
        if (!enabled) {
            Files.deleteIfExists(active.toPath());
            Path binSh = new File(root, "bin/sh").toPath();
            if (Files.isSymbolicLink(binSh)
                    && Paths.get("/var/jb/bin/sh").equals(Files.readSymbolicLink(binSh))) {
                Files.deleteIfExists(binSh);
            }
            return;
        }
        File jb = new File(root, "private/var/jb");
        File extracting = new File(jb, EXTRACTING_MARKER);
        File stamp = new File(root, "System/Library/Caches/idroid/.sileo-stamp");
        boolean initialized = isInstalled(root);

        if (apkArchive != null && apkArchive.isFile()) {
            try (ZipFile apk = new ZipFile(apkArchive)) {
                ZipEntry entry = apk.getEntry(ASSET_ENTRY);
                if (entry != null) {
                    String want = entry.getCrc() + ":" + entry.getSize() + "\n";
                    if (!initialized) {
                        if (!jb.isDirectory() && !jb.mkdirs()) {
                            throw new IOException("cannot create " + jb);
                        }
                        modes.setMode(jb, 0755, true);
                        if (!extracting.isFile()) {
                            Files.deleteIfExists(extracting.toPath());
                            try (OutputStream mOut = new FileOutputStream(extracting)) {
                                mOut.write("1\n".getBytes(StandardCharsets.UTF_8));
                            }
                            modes.setMode(extracting, 0644, false);
                        }
                        // Keep EXTRACTING_MARKER continuously present while cleaning any partial
                        // installation so an interrupted retry cleanup can never leave dpkg/status
                        // or .installed_dopamine behind without the incomplete-install marker.
                        cleanPartialInstall(jb, null);
                        try (InputStream raw = apk.getInputStream(entry);
                             GZIPInputStream gz = new GZIPInputStream(new BufferedInputStream(raw, 65536))) {
                            extractTar(gz, jb, modes);
                        }
                        Files.deleteIfExists(extracting.toPath());
                    } else {
                        repairStrippedSileoBinary(apk, entry, jb, modes);
                    }
                    writeStampIfChanged(stamp, want);
                } else if (!initialized) {
                    Files.deleteIfExists(active.toPath());
                    return;
                }
            }
        } else if (!initialized) {
            Files.deleteIfExists(active.toPath());
            return;
        }

        refreshManagedRuntime(root, jb, modes);
        writeStampIfChanged(active, "1\n");
        modes.setMode(active, 0644, false);
    }

    static void cleanPartialInstall(File jb, CleanupObserver observer) throws IOException {
        cleanChildren(jb, EXTRACTING_MARKER, observer);
    }

    private static void cleanChildren(File dir, String keepName, CleanupObserver observer)
            throws IOException {
        File[] kids = dir.listFiles();
        if (kids == null) return;
        for (File k : kids) {
            if (keepName != null && keepName.equals(k.getName())) continue;
            Path p = k.toPath();
            if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
                cleanChildren(k, null, observer);
            }
            if (observer != null) observer.beforeDelete(k);
            Files.deleteIfExists(p);
        }
    }

    private static void writeStampIfChanged(File stamp, String want) throws IOException {
        if (stamp.isFile()) {
            String have = new String(readAll(stamp), StandardCharsets.UTF_8);
            if (want.equals(have)) return;
        }
        File parent = stamp.getParentFile();
        if (parent != null && !parent.isDirectory()) parent.mkdirs();
        try (OutputStream out = new FileOutputStream(stamp)) {
            out.write(want.getBytes(StandardCharsets.UTF_8));
        }
    }

    static void refreshManagedRuntime(File root, File jb, ModeSetter modes) throws IOException {
        if (!jb.isDirectory()) return;
        String[] rootOwnedDirs = {
            "var/lib/apt",
            "var/lib/apt/lists",
            "var/lib/apt/lists/partial",
            "var/cache/apt",
            "var/cache/apt/archives",
            "var/cache/apt/archives/partial",
            "var/log/apt",
            "Library/dpkg",
            "Library/dpkg/info",
            "Library/dpkg/updates",
            "Library/dpkg/triggers",
        };
        for (String rel : rootOwnedDirs) {
            File dir = new File(jb, rel);
            if (!dir.isDirectory()) dir.mkdirs();
            if (dir.isDirectory()) modes.setMode(dir, 0755, true);
        }
        String[] mobileCacheDirs = {
            "var/lib/apt/sileolists",
            "var/lib/apt/sileolists/partial",
            "tmp",
        };
        for (String rel : mobileCacheDirs) {
            File dir = new File(jb, rel);
            if (!dir.isDirectory()) dir.mkdirs();
            if (dir.isDirectory()) modes.setMode(dir, 0777, true);
        }
        File marker = new File(jb, ".installed_dopamine");
        if (!marker.exists()) {
            if (marker.createNewFile()) modes.setMode(marker, 0644, false);
        }

        ensureVirtualPackages(new File(jb, "Library/dpkg/status"));
        normalizeTweakInjectLayout(jb, modes);

        byte[] uicacheShim = (
            "#!/var/jb/bin/sh\n"
            + "if [ -p /private/var/mobile/Media/iDroidInbox/.wake ]; then\n"
            + "  printf '1' > /private/var/mobile/Media/iDroidInbox/.wake 2>/dev/null || true\n"
            + "fi\n"
            + "exit 0\n"
        ).getBytes(StandardCharsets.UTF_8);
        File usrBin = new File(jb, "usr/bin");
        if (!usrBin.isDirectory()) usrBin.mkdirs();
        if (usrBin.isDirectory()) modes.setMode(usrBin, 0755, true);
        File sbin = new File(jb, "sbin");
        if (!sbin.isDirectory()) sbin.mkdirs();
        if (sbin.isDirectory()) modes.setMode(sbin, 0755, true);
        writeWrapper(new File(usrBin, "uicache"), uicacheShim, modes);

        File pkgClient = new File(root, "usr/libexec/idroid-pkgclient");
        if (pkgClient.isFile()) {
            byte[] clientBytes = readAll(pkgClient);
            writeWrapper(new File(usrBin, "sbreload"), clientBytes, modes);
            writeWrapper(new File(usrBin, "ldrestart"), clientBytes, modes);
            writeWrapper(new File(sbin, "reboot"), clientBytes, modes);
            writeWrapper(new File(usrBin, "launchctl"), clientBytes, modes);

            File jbSileo = new File(jb, "Applications/Sileo.app");
            if (jbSileo.isDirectory()) {
                writeWrapper(new File(jbSileo, "giveMeRoot"), clientBytes, modes);
            }
            File appsDir = new File(root, "private/var/containers/Bundle/Application");
            File[] containers = appsDir.listFiles();
            if (containers != null) {
                for (File cDir : containers) {
                    File sileoApp = new File(cDir, "Sileo.app");
                    File plist = new File(sileoApp, "Info.plist");
                    if (!plist.isFile()) continue;
                    String plistText = new String(readAll(plist), StandardCharsets.ISO_8859_1);
                    if (plistText.contains("org.coolstar.SileoStore")) {
                        writeWrapper(new File(sileoApp, "giveMeRoot"), clientBytes, modes);
                    }
                }
            }
        }

        if (new File(jb, "bin/sh").exists()) {
            File rootBin = new File(root, "bin");
            if (!rootBin.isDirectory()) rootBin.mkdirs();
            if (rootBin.isDirectory()) modes.setMode(rootBin, 0755, true);
            Path binSh = new File(rootBin, "sh").toPath();
            if (!Files.exists(binSh, LinkOption.NOFOLLOW_LINKS)) {
                Files.createSymbolicLink(binSh, Paths.get("/var/jb/bin/sh"));
            }
        }
    }

    /**
     * Resumably normalizes {@code usr/lib/TweakInject} to be the real directory and
     * {@code Library/MobileSubstrate/DynamicLibraries} to be a symlink pointing to it.
     * Safe to retry if interrupted at any step.
     */
    static void normalizeTweakInjectLayout(File jb, ModeSetter modes) throws IOException {
        Path tweakInject = new File(jb, "usr/lib/TweakInject").toPath();
        Path dynLibs = new File(jb, "Library/MobileSubstrate/DynamicLibraries").toPath();

        if (Files.isSymbolicLink(tweakInject)) {
            String target = Files.readSymbolicLink(tweakInject).toString();
            if (target.contains("DynamicLibraries")) {
                Files.delete(tweakInject);
            } else {
                return;
            }
        }

        boolean dynExists = Files.exists(dynLibs, LinkOption.NOFOLLOW_LINKS);
        boolean dynIsSymlink = Files.isSymbolicLink(dynLibs);
        if (!dynExists || dynIsSymlink) {
            return;
        }
        if (!Files.isDirectory(dynLibs, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }

        File tiFile = tweakInject.toFile();
        if (!tiFile.isDirectory() && !tiFile.mkdirs()) {
            throw new IOException("cannot create " + tiFile);
        }
        modes.setMode(tiFile, 0755, true);

        File[] children = dynLibs.toFile().listFiles();
        if (children != null) {
            for (File child : children) {
                Path dst = tweakInject.resolve(child.getName());
                Files.move(child.toPath(), dst, StandardCopyOption.REPLACE_EXISTING);
            }
        }
        File[] remaining = dynLibs.toFile().listFiles();
        if (remaining == null || remaining.length == 0) {
            Files.deleteIfExists(dynLibs);
            Files.createSymbolicLink(dynLibs, Paths.get("/var/jb/usr/lib/TweakInject"));
        }
    }

    static void ensureVirtualPackages(File statusFile) throws IOException {
        if (!statusFile.isFile()) return;
        String raw = new String(readAll(statusFile), StandardCharsets.UTF_8);
        String[] lines = raw.split("\n", -1);
        StringBuilder repaired = new StringBuilder(raw.length() + 512);
        String prev = "";
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (i > 0 && line.startsWith("Package: ") && !prev.isEmpty()) {
                repaired.append('\n');
            }
            if (i > 0) repaired.append('\n');
            repaired.append(line);
            prev = line;
        }
        String txt = repaired.toString();

        String[][] pkgs = {
            {"firmware", "27.2.1", "Virtual iOS firmware version package"},
            {"cy+os.ios", "27.2.1", "Virtual iOS operating system package"},
            {"cy+cpu.arm64", "0", "Virtual arm64 CPU architecture package"},
            {"org.swift.libswift", "5.0", "Virtual Swift runtime package"},
            {"libkrw0-plugin", "1.0", "Virtual libkrw plugin placeholder"},
        };
        StringBuilder add = new StringBuilder();
        for (String[] pkg : pkgs) {
            String header = "Package: " + pkg[0] + "\n";
            if (!txt.startsWith(header) && !txt.contains("\n" + header)) {
                add.append("\nPackage: ").append(pkg[0])
                   .append("\nStatus: install ok installed\nPriority: required\nSection: System\nMaintainer: iDroid\nArchitecture: iphoneos-arm64\nVersion: ")
                   .append(pkg[1])
                   .append("\nDescription: ").append(pkg[2]).append("\n");
            }
        }
        String updated = txt.replace(
            "Package: launchctl\nStatus: install ok installed\n",
            "Package: launchctl\nStatus: hold ok installed\n");
        updated = updated.replaceAll(
            "(?m)(^Package: launchctl\\n(?:[^\\n]+\\n)*?^Version: )(?!99:1\\.2\\.0-idroid$)[^\\n]+",
            "$199:1.2.0-idroid");
        if (add.length() > 0) {
            if (!updated.isEmpty() && !updated.endsWith("\n")) updated += "\n";
            updated += add.toString();
        }
        if (!updated.equals(raw)) {
            File tmp = new File(statusFile.getPath() + ".new");
            try (OutputStream out = new FileOutputStream(tmp)) {
                out.write(updated.getBytes(StandardCharsets.UTF_8));
            }
            if (!tmp.renameTo(statusFile)) {
                Files.move(tmp.toPath(), statusFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        }
    }

    private static void writeWrapper(File file, byte[] wrapper, ModeSetter modes) throws IOException {
        File parent = file.getParentFile();
        if (parent == null || !parent.isDirectory()) return;
        Path p = file.toPath();
        if (!Files.isSymbolicLink(p) && file.isFile() && file.length() == wrapper.length) {
            if (Arrays.equals(readAll(file), wrapper)) {
                modes.setMode(file, 0755, false);
                return;
            }
        }
        File tmp = new File(file.getPath() + ".new");
        try (OutputStream out = new FileOutputStream(tmp)) {
            out.write(wrapper);
        }
        modes.setMode(tmp, 0755, false);
        Files.deleteIfExists(p);
        if (!tmp.renameTo(file)) {
            Files.move(tmp.toPath(), p, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static boolean hasParentTraversal(String rel) {
        for (String seg : rel.split("/")) {
            if ("..".equals(seg)) return true;
        }
        return false;
    }

    private static void mkdirs0755(File dir, File stopAt, ModeSetter modes) throws IOException {
        if (dir == null) return;
        if (!dir.isDirectory()) dir.mkdirs();
        for (File d = dir; d != null; d = d.getParentFile()) {
            if (d.isDirectory()) modes.setMode(d, 0755, true);
            if (d.equals(stopAt)) break;
        }
    }

    static void extractTar(InputStream in, File destRoot, ModeSetter modes) throws IOException {
        String rootCanon = destRoot.getCanonicalPath();
        byte[] hdr = new byte[512];
        byte[] buf = new byte[65536];
        String nextPath = null;
        String nextLink = null;
        while (readFully(in, hdr)) {
            if (allZero(hdr)) break;
            String name = tarString(hdr, 0, 100);
            String prefix = tarString(hdr, 345, 155);
            if (!prefix.isEmpty()) name = prefix + "/" + name;
            int mode = (int) (tarOctal(hdr, 100, 8) & 07777L);
            long size = tarOctal(hdr, 124, 12);
            byte type = hdr[156];
            String link = tarString(hdr, 157, 100);

            if (type == 'L' || type == 'K') {
                String val = readTarText(in, size);
                if (type == 'L') nextPath = val; else nextLink = val;
                continue;
            }
            if (type == 'x' || type == 'g') {
                String pax = readTarText(in, size);
                if (type == 'x') {
                    String[] parsed = parsePax(pax);
                    if (parsed[0] != null) nextPath = parsed[0];
                    if (parsed[1] != null) nextLink = parsed[1];
                }
                continue;
            }

            if (nextPath != null) { name = nextPath; nextPath = null; }
            if (nextLink != null) { link = nextLink; nextLink = null; }
            while (name.startsWith("./")) name = name.substring(2);
            while (name.startsWith("/")) name = name.substring(1);
            if (name.isEmpty() || name.equals(".")) {
                skipTarPayload(in, size);
                continue;
            }

            File dst = new File(destRoot, name);
            if (hasParentTraversal(name) || !dst.getPath().startsWith(destRoot.getPath() + File.separator)) {
                skipTarPayload(in, size);
                continue;
            }

            if (type == '5') {
                mkdirs0755(dst, destRoot, modes);
                if (mode > 0) modes.setMode(dst, mode, true);
                skipTarPayload(in, size);
            } else if (type == '2') {
                mkdirs0755(dst.getParentFile(), destRoot, modes);
                Files.deleteIfExists(dst.toPath());
                Files.createSymbolicLink(dst.toPath(), Paths.get(link));
                skipTarPayload(in, size);
            } else if (type == '1') {
                String relLink = link;
                while (relLink.startsWith("./")) relLink = relLink.substring(2);
                while (relLink.startsWith("/")) relLink = relLink.substring(1);
                File target = new File(destRoot, relLink);
                mkdirs0755(dst.getParentFile(), destRoot, modes);
                Files.deleteIfExists(dst.toPath());
                if (!hasParentTraversal(relLink)
                        && target.getCanonicalPath().startsWith(rootCanon + File.separator)) {
                    try {
                        Files.createLink(dst.toPath(), target.toPath());
                    } catch (IOException | UnsupportedOperationException e) {
                        if (target.isFile()) {
                            copyFile(target, dst, buf, mode > 0 ? mode : 0755, modes);
                        }
                    }
                }
                skipTarPayload(in, size);
            } else if (type == '0' || type == 0) {
                mkdirs0755(dst.getParentFile(), destRoot, modes);
                Files.deleteIfExists(dst.toPath());
                File tmp = new File(dst.getPath() + ".new");
                try (OutputStream out = new FileOutputStream(tmp)) {
                    long rem = size;
                    while (rem > 0) {
                        int want = (int) Math.min(buf.length, rem);
                        int n = in.read(buf, 0, want);
                        if (n < 0) throw new EOFException("truncated tar entry " + name);
                        out.write(buf, 0, n);
                        rem -= n;
                    }
                }
                modes.setMode(tmp, mode > 0 ? mode : 0644, false);
                if (!tmp.renameTo(dst)) {
                    Files.move(tmp.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING);
                }
                long pad = (512 - (size % 512)) % 512;
                skipExact(in, pad);
            } else {
                skipTarPayload(in, size);
            }
        }
    }

    private static void copyFile(File src, File dst, byte[] buf, int mode, ModeSetter modes)
            throws IOException {
        File tmp = new File(dst.getPath() + ".new");
        try (InputStream in = new FileInputStream(src); OutputStream out = new FileOutputStream(tmp)) {
            for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
        }
        modes.setMode(tmp, mode, false);
        if (!tmp.renameTo(dst)) {
            Files.move(tmp.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Repairs a managed rootless {@code Sileo.app/Sileo} binary whose embedded entitlements
     * (specifically {@code com.apple.private.security.no-sandbox}) were stripped by an earlier
     * macOS build of {@code scripts/build-sileo.sh}. Only replaces the executable when its
     * Mach-O {@code LC_UUID} matches the bundled executable, leaving user-upgraded or
     * independently built Sileo binaries untouched. Container copies are left to guest-side
     * {@code jb_sync}, which checks JB ownership markers before syncing from the repaired
     * rootless source and preserves user-installed Sileo IPAs.
     */
    private static void repairStrippedSileoBinary(ZipFile apk, ZipEntry entry, File jb,
            ModeSetter modes) throws IOException {
        File jbSileoBin = new File(jb, "Applications/Sileo.app/Sileo");
        if (!jbSileoBin.isFile() || Files.isSymbolicLink(jbSileoBin.toPath())) return;
        byte[] current = readAll(jbSileoBin);
        if (hasNoSandboxEntitlement(current)) return;
        byte[] currentUuid = readMachOUuid(current);
        if (currentUuid == null) return;
        byte[] good;
        try (InputStream raw = apk.getInputStream(entry);
             GZIPInputStream gz = new GZIPInputStream(new BufferedInputStream(raw, 65536))) {
            good = readTarEntry(gz, "Applications/Sileo.app/Sileo");
        }
        if (good == null || !hasNoSandboxEntitlement(good)) return;
        byte[] goodUuid = readMachOUuid(good);
        if (goodUuid == null || !Arrays.equals(currentUuid, goodUuid)) return;
        writeWrapper(jbSileoBin, good, modes);
        jbSileoBin.setLastModified(System.currentTimeMillis());
    }

    static byte[] readMachOUuid(byte[] data) {
        if (data == null || data.length < 32) return null;
        int sliceOff = 0;
        int sliceLen = data.length;
        int magicBe = readBe32(data, 0);
        if (magicBe == 0xcafebabe) { // FAT_MAGIC
            int nfat = readBe32(data, 4);
            if (nfat <= 0 || nfat > 32 || 8L + (long) nfat * 20L > data.length) return null;
            int pickedOff = -1;
            int pickedSize = 0;
            for (int i = 0; i < nfat; i++) {
                int entryOff = 8 + i * 20;
                int cpuType = readBe32(data, entryOff);
                int off = readBe32(data, entryOff + 8);
                int size = readBe32(data, entryOff + 12);
                if (off < 0 || size < 32 || (long) off + (long) size > data.length) continue;
                if (cpuType == 0x0100000c) { // CPU_TYPE_ARM64
                    pickedOff = off;
                    pickedSize = size;
                    break;
                }
                if (pickedOff < 0) {
                    pickedOff = off;
                    pickedSize = size;
                }
            }
            if (pickedOff < 0) return null;
            sliceOff = pickedOff;
            sliceLen = pickedSize;
        }
        if (sliceLen < 32) return null;
        int magicLe = readLe32(data, sliceOff);
        if (magicLe != 0xfeedfacf) return null; // MH_MAGIC_64 (little-endian arm64)
        int ncmds = readLe32(data, sliceOff + 16);
        int sizeofcmds = readLe32(data, sliceOff + 20);
        if (ncmds <= 0 || sizeofcmds <= 0) return null;
        long cmdsEnd = (long) sliceOff + 32L + (long) sizeofcmds;
        if (cmdsEnd > (long) sliceOff + (long) sliceLen) return null;
        long pos = (long) sliceOff + 32L;
        for (int i = 0; i < ncmds && pos + 8 <= cmdsEnd; i++) {
            int p = (int) pos;
            int cmd = readLe32(data, p);
            int cmdsize = readLe32(data, p + 4);
            if (cmdsize < 8 || pos + (long) cmdsize > cmdsEnd) return null;
            if (cmd == 0x0000001b && cmdsize >= 24) { // LC_UUID
                return Arrays.copyOfRange(data, p + 8, p + 24);
            }
            pos += cmdsize;
        }
        return null;
    }

    private static int readLe32(byte[] data, int off) {
        return (data[off] & 0xff)
                | ((data[off + 1] & 0xff) << 8)
                | ((data[off + 2] & 0xff) << 16)
                | ((data[off + 3] & 0xff) << 24);
    }

    private static int readBe32(byte[] data, int off) {
        return ((data[off] & 0xff) << 24)
                | ((data[off + 1] & 0xff) << 16)
                | ((data[off + 2] & 0xff) << 8)
                | (data[off + 3] & 0xff);
    }

    static boolean hasNoSandboxEntitlement(byte[] data) {
        if (data == null || data.length == 0) return false;
        byte[] key = "<key>com.apple.private.security.no-sandbox</key>".getBytes(StandardCharsets.US_ASCII);
        byte[] trueTag = "<true/>".getBytes(StandardCharsets.US_ASCII);
        int limit = data.length - key.length;
        for (int i = 0; i <= limit; i++) {
            int j = 0;
            while (j < key.length && data[i + j] == key[j]) j++;
            if (j != key.length) continue;
            int p = i + key.length;
            while (p < data.length) {
                byte b = data[p];
                if (b == ' ' || b == '\n' || b == '\r' || b == '\t') p++;
                else break;
            }
            if (p + trueTag.length <= data.length) {
                int k = 0;
                while (k < trueTag.length && data[p + k] == trueTag[k]) k++;
                if (k == trueTag.length) return true;
            }
        }
        return false;
    }

    private static byte[] readTarEntry(InputStream in, String wantPath) throws IOException {
        byte[] hdr = new byte[512];
        byte[] buf = new byte[65536];
        String nextPath = null;
        while (readFully(in, hdr)) {
            if (allZero(hdr)) break;
            String name = tarString(hdr, 0, 100);
            String prefix = tarString(hdr, 345, 155);
            if (!prefix.isEmpty()) name = prefix + "/" + name;
            long size = tarOctal(hdr, 124, 12);
            byte type = hdr[156];
            if (type == 'L') {
                nextPath = readTarText(in, size);
                continue;
            }
            if (type == 'K') {
                readTarText(in, size);
                continue;
            }
            if (type == 'x' || type == 'g') {
                String pax = readTarText(in, size);
                if (type == 'x') {
                    String[] parsed = parsePax(pax);
                    if (parsed[0] != null) nextPath = parsed[0];
                }
                continue;
            }
            if (nextPath != null) { name = nextPath; nextPath = null; }
            while (name.startsWith("./")) name = name.substring(2);
            while (name.startsWith("/")) name = name.substring(1);
            if ((type == '0' || type == 0) && wantPath.equals(name)) {
                if (size < 0 || size > 64L * 1024L * 1024L) return null;
                byte[] out = new byte[(int) size];
                int off = 0;
                while (off < out.length) {
                    int n = in.read(out, off, Math.min(buf.length, out.length - off));
                    if (n < 0) throw new EOFException("truncated tar entry " + name);
                    off += n;
                }
                return out;
            }
            skipTarPayload(in, size);
        }
        return null;
    }

    static void setPosixMode(File f, int mode, boolean directory) throws IOException {
        int host = (mode & 0777) | (directory ? 0700 : 0600);
        Set<PosixFilePermission> perms = EnumSet.noneOf(PosixFilePermission.class);
        if ((host & 0400) != 0) perms.add(PosixFilePermission.OWNER_READ);
        if ((host & 0200) != 0) perms.add(PosixFilePermission.OWNER_WRITE);
        if ((host & 0100) != 0) perms.add(PosixFilePermission.OWNER_EXECUTE);
        if ((host & 0040) != 0) perms.add(PosixFilePermission.GROUP_READ);
        if ((host & 0020) != 0) perms.add(PosixFilePermission.GROUP_WRITE);
        if ((host & 0010) != 0) perms.add(PosixFilePermission.GROUP_EXECUTE);
        if ((host & 0004) != 0) perms.add(PosixFilePermission.OTHERS_READ);
        if ((host & 0002) != 0) perms.add(PosixFilePermission.OTHERS_WRITE);
        if ((host & 0001) != 0) perms.add(PosixFilePermission.OTHERS_EXECUTE);
        Files.setPosixFilePermissions(f.toPath(), perms);
    }

    private static boolean readFully(InputStream in, byte[] dst) throws IOException {
        int off = 0;
        while (off < dst.length) {
            int n = in.read(dst, off, dst.length - off);
            if (n < 0) return off > 0;
            off += n;
        }
        return true;
    }

    private static boolean allZero(byte[] b) {
        for (byte x : b) if (x != 0) return false;
        return true;
    }

    private static String tarString(byte[] b, int off, int len) {
        int end = off;
        while (end < off + len && b[end] != 0) end++;
        return new String(b, off, end - off, StandardCharsets.UTF_8);
    }

    private static long tarOctal(byte[] b, int off, int len) {
        if ((b[off] & 0x80) != 0) {
            long v = b[off] & 0x7f;
            for (int i = 1; i < len; i++) v = (v << 8) | (b[off + i] & 0xff);
            return v;
        }
        long v = 0;
        int end = off + len;
        while (off < end && (b[off] == ' ' || b[off] == 0)) off++;
        while (off < end && b[off] >= '0' && b[off] <= '7') {
            v = (v << 3) + (b[off] - '0');
            off++;
        }
        return v;
    }

    private static String readTarText(InputStream in, long size) throws IOException {
        byte[] data = new byte[(int) Math.min(size, 65536)];
        if (data.length > 0 && !readFully(in, data)) throw new EOFException("truncated tar metadata");
        if (size > data.length) skipExact(in, size - data.length);
        long pad = (512 - (size % 512)) % 512;
        skipExact(in, pad);
        int end = data.length;
        while (end > 0 && (data[end - 1] == 0 || data[end - 1] == '\n')) end--;
        return new String(data, 0, end, StandardCharsets.UTF_8);
    }

    private static String[] parsePax(String pax) {
        String path = null, link = null;
        int i = 0, n = pax.length();
        while (i < n) {
            int sp = pax.indexOf(' ', i);
            if (sp < 0) break;
            int len;
            try {
                len = Integer.parseInt(pax.substring(i, sp));
            } catch (NumberFormatException e) {
                break;
            }
            if (len <= 0 || i + len > n) break;
            String rec = pax.substring(sp + 1, i + len);
            if (rec.endsWith("\n")) rec = rec.substring(0, rec.length() - 1);
            int eq = rec.indexOf('=');
            if (eq > 0) {
                String k = rec.substring(0, eq), v = rec.substring(eq + 1);
                if ("path".equals(k)) path = v;
                else if ("linkpath".equals(k)) link = v;
            }
            i += len;
        }
        return new String[] {path, link};
    }

    private static void skipTarPayload(InputStream in, long size) throws IOException {
        if (size <= 0) return;
        long total = size + ((512 - (size % 512)) % 512);
        skipExact(in, total);
    }

    private static void skipExact(InputStream in, long n) throws IOException {
        byte[] tmp = new byte[4096];
        while (n > 0) {
            long s = in.skip(n);
            if (s > 0) {
                n -= s;
            } else {
                int r = in.read(tmp, 0, (int) Math.min(tmp.length, n));
                if (r < 0) throw new EOFException("unexpected EOF while skipping tar data");
                n -= r;
            }
        }
    }

    static byte[] readAll(File f) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            for (int n; (n = in.read(buf)) > 0; ) all.write(buf, 0, n);
            return all.toByteArray();
        }
    }
}
