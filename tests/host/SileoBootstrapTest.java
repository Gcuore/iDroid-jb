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

            // 7. Repair Sileo.app/Sileo if an earlier macOS build stripped its entitlements,
            //    while preserving already-entitled (e.g. user-upgraded) Sileo binaries.
            byte[] entitledV1 = ("macho-hdr<key>com.apple.private.security.no-sandbox</key>\n\t<true/>v1")
                    .getBytes(StandardCharsets.UTF_8);
            byte[] entitledUser = ("macho-hdr<key>com.apple.private.security.no-sandbox</key><true/>user")
                    .getBytes(StandardCharsets.UTF_8);
            byte[] stripped = ("macho-hdr<key>com.apple.private.security.no-sandbox</key><false/>")
                    .getBytes(StandardCharsets.UTF_8);
            check(SileoBootstrap.hasNoSandboxEntitlement(entitledV1), "detects true no-sandbox entitlement");
            check(!SileoBootstrap.hasNoSandboxEntitlement(stripped), "rejects false no-sandbox entitlement");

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
            File repairJbSileo = new File(rootRepair, "private/var/jb/Applications/Sileo.app/Sileo");
            File repairContainerApp = new File(rootRepair,
                    "private/var/containers/Bundle/Application/TEST-UUID/Sileo.app");
            check(repairContainerApp.mkdirs(), "create container Sileo.app");
            Files.write(new File(repairContainerApp, "Info.plist").toPath(),
                    "<string>org.coolstar.SileoStore</string>".getBytes(StandardCharsets.UTF_8));
            File repairContainerBin = new File(repairContainerApp, "Sileo");
            Files.write(repairContainerBin.toPath(), stripped);
            Files.write(repairJbSileo.toPath(), stripped);

            SileoBootstrap.installOrRefresh(apkEntitled, rootRepair, true);
            check(SileoBootstrap.hasNoSandboxEntitlement(SileoBootstrap.readAll(repairJbSileo)),
                    "stripped jb Sileo binary repaired from archive");
            check(SileoBootstrap.hasNoSandboxEntitlement(SileoBootstrap.readAll(repairContainerBin)),
                    "stripped container Sileo binary repaired from archive");

            // User-upgraded Sileo binary that already carries no-sandbox must not be overwritten.
            Files.write(repairJbSileo.toPath(), entitledUser);
            SileoBootstrap.installOrRefresh(apkEntitled, rootRepair, true);
            check(new String(SileoBootstrap.readAll(repairJbSileo), StandardCharsets.UTF_8).endsWith("user"),
                    "already-entitled Sileo binary is preserved on refresh");
        } finally {
            deleteTree(tmp);
        }
    }
}
