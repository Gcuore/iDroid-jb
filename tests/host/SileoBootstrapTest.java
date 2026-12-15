// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public final class SileoBootstrapTest {
    private static void check(boolean ok, String msg) {
        if (!ok) throw new AssertionError(msg);
    }

    private static void writeOctal(byte[] hdr, int off, int len, long val) {
        String oct = Long.toOctalString(val);
        int pad = len - 1 - oct.length();
        for (int i = 0; i < pad; i++) hdr[off + i] = '0';
        for (int i = 0; i < oct.length(); i++) hdr[off + pad + i] = (byte) oct.charAt(i);
        hdr[off + len - 1] = 0;
    }

    private static void writeTarEntry(OutputStream out, String name, int mode, byte type,
                                      String link, byte[] data) throws IOException {
        byte[] hdr = new byte[512];
        byte[] nb = name.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(nb, 0, hdr, 0, Math.min(nb.length, 100));
        writeOctal(hdr, 100, 8, mode);
        writeOctal(hdr, 108, 8, 0);
        writeOctal(hdr, 116, 8, 0);
        writeOctal(hdr, 124, 12, data == null ? 0 : data.length);
        writeOctal(hdr, 136, 12, 1700000000L);
        for (int i = 148; i < 156; i++) hdr[i] = ' ';
        hdr[156] = type;
        if (link != null) {
            byte[] lb = link.getBytes(StandardCharsets.UTF_8);
            System.arraycopy(lb, 0, hdr, 157, Math.min(lb.length, 100));
        }
        System.arraycopy("ustar\0".getBytes(StandardCharsets.US_ASCII), 0, hdr, 257, 6);
        System.arraycopy("00".getBytes(StandardCharsets.US_ASCII), 0, hdr, 263, 2);
        long sum = 0;
        for (byte b : hdr) sum += (b & 0xff);
        writeOctal(hdr, 148, 7, sum);
        hdr[155] = ' ';
        out.write(hdr);
        if (data != null && data.length > 0) {
            out.write(data);
            int pad = (512 - (data.length % 512)) % 512;
            if (pad > 0) out.write(new byte[pad]);
        }
    }

    private static byte[] buildSampleTarGz(String markerPayload) throws IOException {
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(raw)) {
            writeTarEntry(gz, "bin/sh", 0755, (byte) '0', null, "#!/bin/sh\n".getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gz, "etc/readonly.conf", 0440, (byte) '0', null, "cfg=1\n".getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gz, "etc/apt/sources.list.d/sileo.sources", 0644, (byte) '0', null,
                    "Types: deb\nURIs: https://repo.chariz.com/\n".getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gz, "usr/bin/bundled-tool", 0755, (byte) '0', null,
                    markerPayload.getBytes(StandardCharsets.UTF_8));
            // Deliberately lack trailing blank line before virtual package append to test repair.
            writeTarEntry(gz, "Library/dpkg/status", 0644, (byte) '0', null,
                    ("Package: launchctl\nStatus: install ok installed\nVersion: 1.0\n"
                     + "Package: dpkg\nStatus: install ok installed\nVersion: 1.22.0")
                            .getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gz, "Applications/Sileo.app/Sileo", 0755, (byte) '0', null,
                    "sileo-main".getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gz, "../escape.txt", 0644, (byte) '0', null,
                    "bad".getBytes(StandardCharsets.UTF_8));
            gz.write(new byte[1024]);
        }
        return raw.toByteArray();
    }

    private static void writeApk(File apk, byte[] jbTarGz) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(apk))) {
            zos.putNextEntry(new ZipEntry(SileoBootstrap.ASSET_ENTRY));
            zos.write(jbTarGz);
            zos.closeEntry();
        }
    }

    private static void deleteTree(Path root) throws IOException {
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) return;
        Files.walk(root).sorted(Comparator.reverseOrder()).forEach(p -> {
            try { Files.deleteIfExists(p); } catch (IOException ignored) { }
        });
    }

    public static void main(String[] args) throws Exception {
        Path tmp = Files.createTempDirectory("sileo-bootstrap-test");
        try {
            File root = tmp.resolve("root").toFile();
            File apk1 = tmp.resolve("v1.apk").toFile();
            File apk2 = tmp.resolve("v2.apk").toFile();
            writeApk(apk1, buildSampleTarGz("v1"));
            writeApk(apk2, buildSampleTarGz("v2-upgraded"));

            // 1. Disabled by default: stock guest environment keeps zero /private/var/jb or /bin/sh.
            SileoBootstrap.installOrRefresh(apk1, root, false);
            check(!new File(root, "private/var/jb").exists(), "stock root has no /private/var/jb");
            check(!Files.exists(new File(root, "bin/sh").toPath(), LinkOption.NOFOLLOW_LINKS),
                    "stock root has no /bin/sh symlink");

            // 2. First opt-in extraction records 0440 restrictive modes, blocks ../ traversal, repairs
            //    dpkg/status blank-line separation, and stages idroid-pkgclient shims.
            File libexec = new File(root, "usr/libexec");
            check(libexec.mkdirs(), "create usr/libexec");
            Files.write(new File(libexec, "idroid-pkgclient").toPath(),
                    "pkgclient-v1".getBytes(StandardCharsets.UTF_8));

            Map<String, Integer> recordedModes = new HashMap<>();
            SileoBootstrap.ModeSetter recorder = (f, mode, dir) -> {
                SileoBootstrap.setPosixMode(f, mode, dir);
                String pth = f.getCanonicalPath();
                if (pth.endsWith(".new")) pth = pth.substring(0, pth.length() - 4);
                recordedModes.put(pth, mode);
            };
            SileoBootstrap.installOrRefresh(apk1, root, true, recorder);

            File jb = new File(root, "private/var/jb");
            check(SileoBootstrap.isInstalled(root), "bootstrap marked installed");
            check(!new File(root, "private/var/escape.txt").exists(), "tar traversal blocked");
            File roConf = new File(jb, "etc/readonly.conf");
            check(Integer.valueOf(0440).equals(recordedModes.get(roConf.getCanonicalPath())),
                    "readonly.conf preserves 0440 guest mode");
            check(roConf.canWrite(), "host readonly.conf remains owner-writable for xattrs");

            String status = new String(SileoBootstrap.readAll(new File(jb, "Library/dpkg/status")),
                    StandardCharsets.UTF_8);
            check(status.contains("Version: 99:1.2.0-idroid\n\nPackage: dpkg\n"),
                    "missing blank line between launchctl and dpkg repaired");
            check(status.contains("\n\nPackage: libkrw0-plugin\n"),
                    "virtual package stanzas blank-line separated");
            check("pkgclient-v1".equals(new String(
                    SileoBootstrap.readAll(new File(jb, "Applications/Sileo.app/giveMeRoot")),
                    StandardCharsets.UTF_8)), "giveMeRoot staged");

            // 3. Upgrade preservation: remove Sileo.app, sileo.sources, and bundled-tool, update
            //    idroid-pkgclient and APK archive, and verify removed items stay removed while
            //    managed shims (sbreload/ldrestart/launchctl/reboot) update to v2.
            deleteTree(new File(jb, "Applications/Sileo.app").toPath());
            check(new File(jb, "etc/apt/sources.list.d/sileo.sources").delete(), "delete repo");
            check(new File(jb, "usr/bin/bundled-tool").delete(), "delete bundled tool");
            Files.write(new File(libexec, "idroid-pkgclient").toPath(),
                    "pkgclient-v2".getBytes(StandardCharsets.UTF_8));

            SileoBootstrap.installOrRefresh(apk2, root, true, recorder);
            check(!new File(jb, "Applications/Sileo.app").exists(),
                    "removed Sileo.app is not restored on upgrade");
            check(!new File(jb, "etc/apt/sources.list.d/sileo.sources").exists(),
                    "removed APT source list is not restored on upgrade");
            check(!new File(jb, "usr/bin/bundled-tool").exists(),
                    "removed package binary is not restored on upgrade");
            check("pkgclient-v2".equals(new String(
                    SileoBootstrap.readAll(new File(jb, "usr/bin/sbreload")),
                    StandardCharsets.UTF_8)), "managed sbreload shim updated to v2");

            // 4. Interrupted DynamicLibraries -> TweakInject migration retries and completes cleanly.
            File ti = new File(jb, "usr/lib/TweakInject");
            File dl = new File(jb, "Library/MobileSubstrate/DynamicLibraries");
            check(ti.mkdirs() && dl.mkdirs(), "create interrupted split tweak dirs");
            Files.write(new File(ti, "AlreadyMoved.dylib").toPath(), "a".getBytes(StandardCharsets.UTF_8));
            Files.write(new File(dl, "Remaining.dylib").toPath(), "b".getBytes(StandardCharsets.UTF_8));
            Files.write(new File(dl, "Remaining.plist").toPath(), "c".getBytes(StandardCharsets.UTF_8));

            SileoBootstrap.normalizeTweakInjectLayout(jb, SileoBootstrap::setPosixMode);
            check(Files.isSymbolicLink(dl.toPath()), "DynamicLibraries converted to symlink");
            check(Paths.get("/var/jb/usr/lib/TweakInject").equals(Files.readSymbolicLink(dl.toPath())),
                    "DynamicLibraries points to /var/jb/usr/lib/TweakInject");
            check(new File(ti, "AlreadyMoved.dylib").isFile()
                    && new File(ti, "Remaining.dylib").isFile()
                    && new File(ti, "Remaining.plist").isFile(),
                    "all tweak files preserved and merged into TweakInject");
            check(SileoBootstrap.isActiveForBoot(root), "active marker written when enabled");

            // 5. Enabled -> disabled reboot clears active boot marker and /bin/sh symlink while
            //    preserving /private/var/jb package state for re-enablement.
            SileoBootstrap.installOrRefresh(apk2, root, false, recorder);
            check(!SileoBootstrap.isActiveForBoot(root), "active marker cleared when disabled");
            check(!Files.exists(new File(root, "bin/sh").toPath(), LinkOption.NOFOLLOW_LINKS),
                    "/bin/sh symlink removed when disabled");
            check(SileoBootstrap.isInstalled(root), "installed package data preserved when disabled");
            check(new File(ti, "Remaining.dylib").isFile(), "user tweak files preserved when disabled");
            SileoBootstrap.installOrRefresh(apk2, root, true, recorder);
            check(SileoBootstrap.isActiveForBoot(root), "active marker restored on re-enable");
            check(Files.isSymbolicLink(new File(root, "bin/sh").toPath()),
                    "/bin/sh symlink restored on re-enable");

            // 6. Interrupted first extraction after writing Library/dpkg/status (and interrupted
            //    retry cleanup while installation indicators remain) must keep .idroid_extracting
            //    present and complete extraction cleanly on the next boot.
            File rootInterrupted = tmp.resolve("root-interrupted").toFile();
            File truncatedApk = tmp.resolve("truncated.apk").toFile();
            ByteArrayOutputStream truncRaw = new ByteArrayOutputStream();
            try (GZIPOutputStream gz = new GZIPOutputStream(truncRaw)) {
                writeTarEntry(gz, "Library/dpkg/status", 0644, (byte) '0', null,
                        "Package: dpkg\nStatus: install ok installed\nVersion: 1.22.0\n"
                                .getBytes(StandardCharsets.UTF_8));
                // Truncated mid-entry for Applications/Sileo.app/Sileo (header claims 100 bytes, only 10 written)
                byte[] badHdr = new byte[512];
                byte[] nb = "Applications/Sileo.app/Sileo".getBytes(StandardCharsets.UTF_8);
                System.arraycopy(nb, 0, badHdr, 0, nb.length);
                writeOctal(badHdr, 100, 8, 0755);
                writeOctal(badHdr, 108, 8, 0);
                writeOctal(badHdr, 116, 8, 0);
                writeOctal(badHdr, 124, 12, 100);
                writeOctal(badHdr, 136, 12, 1700000000L);
                for (int i = 148; i < 156; i++) badHdr[i] = ' ';
                badHdr[156] = '0';
                System.arraycopy("ustar\0".getBytes(StandardCharsets.US_ASCII), 0, badHdr, 257, 6);
                System.arraycopy("00".getBytes(StandardCharsets.US_ASCII), 0, badHdr, 263, 2);
                long sum = 0;
                for (byte b : badHdr) sum += (b & 0xff);
                writeOctal(badHdr, 148, 7, sum);
                badHdr[155] = ' ';
                gz.write(badHdr);
                gz.write(new byte[10]);
            }
            writeApk(truncatedApk, truncRaw.toByteArray());
            boolean threwOnTruncated = false;
            try {
                SileoBootstrap.installOrRefresh(truncatedApk, rootInterrupted, true);
            } catch (IOException expected) {
                threwOnTruncated = true;
            }
            check(threwOnTruncated, "truncated archive throws IOException");
            File jbInterrupted = new File(rootInterrupted, "private/var/jb");
            check(new File(jbInterrupted, "Library/dpkg/status").isFile(),
                    "dpkg/status was already extracted before interruption");
            check(!SileoBootstrap.isInstalled(rootInterrupted),
                    "interrupted first extraction is NOT marked installed");
            check(!SileoBootstrap.isActiveForBoot(rootInterrupted),
                    "interrupted first extraction is NOT marked active");

            // Simulate retry cleanup interrupted before dpkg/status or .installed_dopamine is
            // removed: EXTRACTING_MARKER must never be visited or deleted by cleanPartialInstall.
            Files.write(new File(jbInterrupted, ".installed_dopamine").toPath(),
                    "partial\n".getBytes(StandardCharsets.UTF_8));
            boolean cleanupInterrupted = false;
            try {
                SileoBootstrap.cleanPartialInstall(jbInterrupted, target -> {
                    check(!SileoBootstrap.EXTRACTING_MARKER.equals(target.getName()),
                            "cleanPartialInstall must never delete EXTRACTING_MARKER");
                    if ("status".equals(target.getName())
                            || ".installed_dopamine".equals(target.getName())) {
                        throw new IOException("simulated termination during retry cleanup");
                    }
                });
            } catch (IOException expected) {
                cleanupInterrupted = true;
            }
            check(cleanupInterrupted, "simulated cleanup interruption threw IOException");
            check(new File(jbInterrupted, SileoBootstrap.EXTRACTING_MARKER).isFile(),
                    "EXTRACTING_MARKER remains present across interrupted retry cleanup");
            check(new File(jbInterrupted, "Library/dpkg/status").isFile()
                    || new File(jbInterrupted, ".installed_dopamine").isFile(),
                    "installation indicator still present after interrupted cleanup");
            check(!SileoBootstrap.isInstalled(rootInterrupted),
                    "partial tree after interrupted cleanup is still NOT considered installed");

            // Retry on next boot with intact apk1 completes full extraction including Sileo.app.
            SileoBootstrap.installOrRefresh(apk1, rootInterrupted, true);
            check(SileoBootstrap.isInstalled(rootInterrupted),
                    "retry after interrupted cleanup marks bootstrap installed");
            check(!new File(jbInterrupted, SileoBootstrap.EXTRACTING_MARKER).exists(),
                    "EXTRACTING_MARKER removed once extraction completes");
            check(new File(jbInterrupted, "Applications/Sileo.app/Sileo").isFile(),
                    "retry after interrupted cleanup extracts Sileo.app/Sileo");

            // 7. Repair managed rootless Sileo.app/Sileo only when its Mach-O LC_UUID matches
            //    the bundled executable and its no-sandbox entitlement was stripped. Preserve
            //    already-entitled binaries, differently built/versioned executables lacking the
            //    entitlement, and marker-free user-installed Sileo IPAs in app containers.
            byte[] uuidBundled = new byte[] {
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
            };
            byte[] uuidOther = new byte[] {
                0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
            };
            byte[] entitledV1 = makeMachO(uuidBundled,
                    "<key>com.apple.private.security.no-sandbox</key>\n\t<true/>v1");
            byte[] entitledUser = makeMachO(uuidOther,
                    "<key>com.apple.private.security.no-sandbox</key><true/>user");
            byte[] strippedSameBuild = makeMachO(uuidBundled,
                    "<key>com.apple.private.security.no-sandbox</key><false/>stripped");
            byte[] otherBuildNoEnt = makeMachO(uuidOther, "other-build-no-entitlement");
            byte[] userIpaNoEnt = makeMachO(uuidBundled, "user-ipa-in-container");
            check(SileoBootstrap.hasNoSandboxEntitlement(entitledV1), "detects true no-sandbox entitlement");
            check(!SileoBootstrap.hasNoSandboxEntitlement(strippedSameBuild), "rejects false no-sandbox entitlement");
            check(java.util.Arrays.equals(uuidBundled, SileoBootstrap.readMachOUuid(entitledV1)),
                    "parses 64-bit Mach-O LC_UUID");
            check(SileoBootstrap.readMachOUuid("not-macho".getBytes(StandardCharsets.UTF_8)) == null,
                    "returns null LC_UUID for non-Mach-O input");

            ByteArrayOutputStream entitledTar = new ByteArrayOutputStream();
            try (GZIPOutputStream gz = new GZIPOutputStream(entitledTar)) {
                writeTarEntry(gz, "Library/dpkg/status", 0644, (byte) '0', null,
                        "Package: dpkg\nStatus: install ok installed\nVersion: 1.22.0\n"
                                .getBytes(StandardCharsets.UTF_8));
                writeTarEntry(gz, "Applications/Sileo.app/Info.plist", 0644, (byte) '0', null,
                        "<string>org.coolstar.SileoStore</string>".getBytes(StandardCharsets.UTF_8));
                writeTarEntry(gz, "Applications/Sileo.app/Sileo", 0755, (byte) '0', null, entitledV1);
                gz.write(new byte[1024]);
            }
            File apkEntitled = tmp.resolve("entitled.apk").toFile();
            writeApk(apkEntitled, entitledTar.toByteArray());

            File rootRepair = tmp.resolve("root-repair").toFile();
            SileoBootstrap.installOrRefresh(apk1, rootRepair, true);
            File pkgClientSrc = new File(rootRepair, "usr/libexec/idroid-pkgclient");
            check(pkgClientSrc.getParentFile().mkdirs() || pkgClientSrc.getParentFile().isDirectory(),
                    "create usr/libexec for pkgclient");
            byte[] pkgClientBytes = "idroid-pkgclient-bin".getBytes(StandardCharsets.UTF_8);
            Files.write(pkgClientSrc.toPath(), pkgClientBytes);
            File repairJbSileo = new File(rootRepair, "private/var/jb/Applications/Sileo.app/Sileo");
            File repairJbGiveMeRoot = new File(rootRepair, "private/var/jb/Applications/Sileo.app/giveMeRoot");
            File userContainerApp = new File(rootRepair,
                    "private/var/containers/Bundle/Application/USER-IPA-UUID/Sileo.app");
            check(userContainerApp.mkdirs(), "create marker-free user IPA container Sileo.app");
            Files.write(new File(userContainerApp, "Info.plist").toPath(),
                    "<string>org.coolstar.SileoStore</string>".getBytes(StandardCharsets.UTF_8));
            File userContainerBin = new File(userContainerApp, "Sileo");
            File userContainerHelper = new File(userContainerApp, "giveMeRoot");
            byte[] userIpaHelper = "user-ipa-custom-helper".getBytes(StandardCharsets.UTF_8);
            Files.write(userContainerBin.toPath(), userIpaNoEnt);
            Files.write(userContainerHelper.toPath(), userIpaHelper);
            Files.write(repairJbSileo.toPath(), strippedSameBuild);

            SileoBootstrap.installOrRefresh(apkEntitled, rootRepair, true);
            check(SileoBootstrap.hasNoSandboxEntitlement(SileoBootstrap.readAll(repairJbSileo)),
                    "stripped jb Sileo binary with matching LC_UUID repaired from archive");
            check(java.util.Arrays.equals(pkgClientBytes, SileoBootstrap.readAll(repairJbGiveMeRoot)),
                    "managed rootless Sileo giveMeRoot refreshed from idroid-pkgclient");
            check(java.util.Arrays.equals(userIpaNoEnt, SileoBootstrap.readAll(userContainerBin)),
                    "marker-free user Sileo IPA main executable survives refresh unchanged");
            check(java.util.Arrays.equals(userIpaHelper, SileoBootstrap.readAll(userContainerHelper)),
                    "marker-free user Sileo IPA giveMeRoot survives refresh unchanged");

            // A differently built/versioned Sileo lacking the entitlement must remain untouched.
            Files.write(repairJbSileo.toPath(), otherBuildNoEnt);
            SileoBootstrap.installOrRefresh(apkEntitled, rootRepair, true);
            check(java.util.Arrays.equals(otherBuildNoEnt, SileoBootstrap.readAll(repairJbSileo)),
                    "different-UUID Sileo binary without entitlement is preserved on refresh");

            // User-upgraded Sileo binary that already carries no-sandbox must not be overwritten.
            Files.write(repairJbSileo.toPath(), entitledUser);
            SileoBootstrap.installOrRefresh(apkEntitled, rootRepair, true);
            check(java.util.Arrays.equals(entitledUser, SileoBootstrap.readAll(repairJbSileo)),
                    "already-entitled Sileo binary is preserved on refresh");
        } finally {
            deleteTree(tmp);
        }
    }

    private static byte[] makeMachO(byte[] uuid16, String tail) {
        byte[] suffix = tail.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[32 + 24 + suffix.length];
        putLe32(out, 0, 0xfeedfacf); // MH_MAGIC_64
        putLe32(out, 4, 0x0100000c); // CPU_TYPE_ARM64
        putLe32(out, 12, 2);         // MH_EXECUTE
        putLe32(out, 16, 1);         // ncmds
        putLe32(out, 20, 24);        // sizeofcmds
        putLe32(out, 32, 0x0000001b); // LC_UUID
        putLe32(out, 36, 24);         // cmdsize
        System.arraycopy(uuid16, 0, out, 40, 16);
        System.arraycopy(suffix, 0, out, 56, suffix.length);
        return out;
    }

    private static void putLe32(byte[] buf, int off, int v) {
        buf[off] = (byte) (v & 0xff);
        buf[off + 1] = (byte) ((v >>> 8) & 0xff);
        buf[off + 2] = (byte) ((v >>> 16) & 0xff);
        buf[off + 3] = (byte) ((v >>> 24) & 0xff);
    }
}
