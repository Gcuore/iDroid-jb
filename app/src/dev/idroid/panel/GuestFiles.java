// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;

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
import java.util.Arrays;
import java.util.Enumeration;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * This project's own files for iOS/iPadOS's side that the package carries as assets and puts into
 * the root at every boot, so that they are always of the package's build: the speaker's
 * driver (guest/audio, scripts/build-audio.sh), the installer, DNS, and fallback shell daemons,
 * the rootless Procursus bootstrap + Sileo archive (assets/sileo/jb.tar.gz), and the optional
 * camera provider. The app also installs the managed preference for an 8-bit framebuffer.
 */
final class GuestFiles {
    private static final String TAG = "iDroid";

    private GuestFiles() { }

    static void install(Context c, File root, boolean enableCamera) {
        Device device = Device.current(c);
        if (device == Device.MAC) {
            copy(c, "assets/audio-mac/iDroidAudio.driver/", new File(root, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver"));
            copy(c, "assets/daemons-mac/", new File(root, "usr/libexec"));
            ensureAndroidStorageMountPoints(root, device);
            daemonJobs(c, root);
            timeZone(root, device);
            registry(c, root);
            return;
        }
        if (!device.ios()) {  // the daemons and the driver are built for iOS
            // fwprep's part of an update all the same: its daemon lists and the cache's code
            // patches for a root an older build prepared (iDroid's own jobs it leaves out there).
            daemonJobs(c, root);
            registry(c, root);
            return;
        }
        copy(c, "assets/audio/iDroidAudio.driver/", new File(root, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver"));
        copy(c, "assets/daemons/", new File(root, "usr/libexec"));
        new File(root, "usr/libexec/idroid-locationd").delete();  // superseded by #888 idroid-location
        installSileoBootstrap(c, root);
        ensureFallbackShell(root);
        ensureAndroidStorageMountPoints(root, device);
        daemonJobs(c, root);
        shallowFramebuffer(root);
        new File(root, "private/var/mobile/Downloads").mkdirs();
        timeZone(root, device);
        registry(c, root);
        if (enableCamera) camera(c, root);
    }

    /**
     * Creates empty real mountpoint directories inside the guest rootfs so ikernel's
     * --android-storage bind mount (/storage/emulated/0) shows up as a native folder in:
     *   - iOS stock Files.app ("On My iPad / On My iPhone" -> Android)
     *   - /private/var/idroid/Android and /Android (shell / apps)
     *   - /Volumes/Android on macOS
     */
    private static void ensureAndroidStorageMountPoints(File root, Device device) {
        File idroidAndroid = new File(root, "private/var/idroid/Android");
        idroidAndroid.mkdirs();
        chmod(idroidAndroid, 0755);
        File topLink = new File(root, "Android");
        if (!topLink.exists()) {
            try {
                Os.symlink("private/var/idroid/Android", topLink.getPath());
            } catch (ErrnoException ignored) {
            }
        }
        if (device == Device.MAC) {
            File vol = new File(root, "Volumes/Android");
            vol.mkdirs();
            chmod(vol, 0755);
            return;
        }
        File appGroups = new File(root, "private/var/mobile/Containers/Shared/AppGroup");
        File[] groups = appGroups.listFiles();
        if (groups == null) return;
        for (File group : groups) {
            if (!group.isDirectory()) continue;
            File fps = new File(group, "File Provider Storage");
            if (!fps.isDirectory()) continue;
            File mountDir = new File(fps, "Android");
            if (mountDir.mkdirs() || mountDir.isDirectory()) {
                chmod(mountDir, 0755);
            }
        }
    }

    /**
     * Unpacks the bundled Procursus rootless bootstrap (dpkg, apt, coreutils, dash/bash, CLI tools)
     * and Sileo (assets/sileo/jb.tar.gz) into root/private/var/jb, preserving POSIX symlinks,
     * hardlinks, and mode bits. Guarded by a stamp so user-installed packages and APT sources are
     * preserved across boots and APK upgrades.
     */
    private static void installSileoBootstrap(Context c, File root) {
        File jb = new File(root, "private/var/jb");
        File stamp = new File(root, "System/Library/Caches/idroid/.sileo-stamp");
        try (ZipFile apk = new ZipFile(c.getApplicationInfo().sourceDir)) {
            ZipEntry entry = apk.getEntry("assets/sileo/jb.tar.gz");
            if (entry == null) return;
            String want = entry.getCrc() + ":" + entry.getSize() + "\n";
            if (new File(jb, "Applications/Sileo.app/Sileo").exists() && stamp.isFile()) {
                try {
                    String have = new String(readAll(stamp), StandardCharsets.UTF_8);
                    if (want.equals(have)) {
                        ensureSileoRuntimeDirs(root, jb);
                        return;
                    }
                } catch (IOException ignored) {
                }
            }
            if (!jb.isDirectory() && !jb.mkdirs()) {
                Log.w(TAG, "cannot create " + jb);
                return;
            }
            chmod(jb, 0755);
            boolean hasUserDpkg = new File(jb, "Library/dpkg/status").isFile();
            try (InputStream raw = apk.getInputStream(entry);
                 GZIPInputStream gz = new GZIPInputStream(new BufferedInputStream(raw, 65536))) {
                extractTar(gz, jb, hasUserDpkg);
            }
            File parent = stamp.getParentFile();
            if (parent != null) parent.mkdirs();
            try (OutputStream out = new FileOutputStream(stamp)) {
                out.write(want.getBytes(StandardCharsets.UTF_8));
            }
            ensureSileoRuntimeDirs(root, jb);
            Log.i(TAG, "installed Sileo and Procursus rootless bootstrap into " + jb);
        } catch (IOException e) {
            Log.w(TAG, "cannot install Sileo bootstrap", e);
        }
    }

    private static boolean hasParentTraversal(String rel) {
        for (String seg : rel.split("/")) {
            if ("..".equals(seg)) return true;
        }
        return false;
    }

    private static void mkdirs0755(File dir, File stopAt) {
        if (dir == null) return;
        dir.mkdirs();
        for (File d = dir; d != null; d = d.getParentFile()) {
            chmod(d, 0755);
            if (d.equals(stopAt)) break;
        }
    }

    /** POSIX ustar / PAX / GNU-LongName tar extractor preserving symlinks, hardlinks, and modes. */
    private static void extractTar(InputStream in, File destRoot, boolean preserveUserState) throws IOException {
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
            long mode = tarOctal(hdr, 100, 8);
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
            // On upgrades over an existing user dpkg database, never overwrite already-present
            // files or symlinks (which may have been upgraded via apt/dpkg); only populate missing
            // entries. Compatibility shims and giveMeRoot are updated explicitly afterwards.
            if (preserveUserState && type != '5' && Files.exists(dst.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                skipTarPayload(in, size);
                continue;
            }
            boolean isAptOrSileoUserFile = name.equals("etc/apt/sources.list")
                    || name.startsWith("etc/apt/sources.list.d/")
                    || name.startsWith("etc/apt/sileo.list.d/")
                    || name.startsWith("etc/apt/trusted.gpg.d/")
                    || name.startsWith("var/lib/apt/sileolists/")
                    || name.startsWith("var/lib/apt/lists/");
            boolean isDpkgStatus = name.equals("Library/dpkg/status") || name.equals("var/lib/dpkg/status");
            if ((isAptOrSileoUserFile || (preserveUserState && isDpkgStatus)) && dst.exists() && !dst.isDirectory()) {
                skipTarPayload(in, size);
                continue;
            }

            if (type == '5') {
                mkdirs0755(dst, destRoot);
                chmod(dst, (int) mode);
                skipTarPayload(in, size);
            } else if (type == '2') {
                mkdirs0755(dst.getParentFile(), destRoot);
                deleteIfExists(dst);
                try {
                    Os.symlink(link, dst.getPath());
                } catch (ErrnoException e) {
                    Log.w(TAG, "tar symlink " + name + " -> " + link + ": " + e.getMessage());
                }
                skipTarPayload(in, size);
            } else if (type == '1') {
                String relLink = link;
                while (relLink.startsWith("./")) relLink = relLink.substring(2);
                while (relLink.startsWith("/")) relLink = relLink.substring(1);
                File target = new File(destRoot, relLink);
                mkdirs0755(dst.getParentFile(), destRoot);
                deleteIfExists(dst);
                try {
                    if (!hasParentTraversal(relLink)
                            && target.getCanonicalPath().startsWith(rootCanon + File.separator)) {
                        try {
                            Os.link(target.getPath(), dst.getPath());
                        } catch (ErrnoException e) {
                            // Android SELinux denies hard links in app data dirs; copy regular files.
                            if (target.isFile()) {
                                copyFile(target, dst, buf);
                                chmod(dst, (int) mode);
                            } else {
                                Log.w(TAG, "tar hardlink " + name + " -> " + link + ": " + e.getMessage());
                            }
                        }
                    }
                } catch (IOException e) {
                    Log.w(TAG, "tar hardlink " + name + " -> " + link + ": " + e.getMessage());
                }
                skipTarPayload(in, size);
            } else if (type == '0' || type == 0) {
                mkdirs0755(dst.getParentFile(), destRoot);
                deleteIfExists(dst);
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
                chmod(tmp, (int) mode);
                if (!tmp.renameTo(dst)) {
                    tmp.delete();
                    throw new IOException("cannot place " + dst);
                }
                long pad = (512 - (size % 512)) % 512;
                skipExact(in, pad);
            } else {
                skipTarPayload(in, size);
            }
        }
    }

    private static void copyFile(File src, File dst, byte[] buf) throws IOException {
        File tmp = new File(dst.getPath() + ".new");
        try (InputStream in = new FileInputStream(src); OutputStream out = new FileOutputStream(tmp)) {
            for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
        }
        if (!tmp.renameTo(dst)) {
            tmp.delete();
            throw new IOException("cannot copy hardlink target to " + dst);
        }
    }

    private static void deleteIfExists(File f) {
        try {
            Files.deleteIfExists(f.toPath());
        } catch (IOException ignored) {
        }
    }

    private static void chmod(File f, int mode) {
        if (mode <= 0) return;
        try {
            Os.chmod(f.getPath(), mode & 07777);
        } catch (ErrnoException e) {
            try {
                Os.chmod(f.getPath(), mode & 0777);
            } catch (ErrnoException ignored) {
            }
        }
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


    /**
     * Ensures Sileo / APT / dpkg runtime directories exist with appropriate permissions, stages
     * the peer-authenticated giveMeRoot client (idroid-pkgclient) into Sileo.app, keeps the
     * iOS 27 sbreload/ldrestart/reboot/launchctl shims up to date, and fixes legacy sources.
     */
    private static void ensureSileoRuntimeDirs(File root, File jb) {
        String[] rootOwnedDirs = {
            "sbin",
            "var/lib/apt",
            "var/lib/apt/lists",
            "var/lib/apt/lists/partial",
            "var/cache/apt",
            "var/cache/apt/archives",
            "var/cache/apt/archives/partial",
            "var/log/apt",
            "etc/apt/sources.list.d",
            "Library/dpkg",
            "Library/dpkg/info",
            "Library/dpkg/updates",
            "Library/dpkg/triggers",
        };
        for (String rel : rootOwnedDirs) {
            File dir = new File(jb, rel);
            dir.mkdirs();
            chmod(dir, 0755);
        }
        String[] mobileCacheDirs = {
            "var/lib/apt/sileolists",
            "var/lib/apt/sileolists/partial",
            "tmp",
        };
        for (String rel : mobileCacheDirs) {
            File dir = new File(jb, rel);
            dir.mkdirs();
            chmod(dir, 0777);
        }
        // Sileo 2.5.1 checks /var/jb/.installed_dopamine to classify the bootstrap as Procursus
        // rootless; without it, mv/cp/rm/ln/mkdir/chmod resolve to nonexistent /bin/* paths.
        File marker = new File(jb, ".installed_dopamine");
        if (!marker.exists()) {
            try {
                marker.createNewFile();
                chmod(marker, 0644);
            } catch (IOException ignored) {
            }
        }
        File procursus = new File(jb, "etc/apt/sources.list.d/procursus.sources");
        if (procursus.isFile()) {
            try {
                String txt = new String(readAll(procursus), StandardCharsets.UTF_8);
                if (txt.contains("Suites: iphoneos-arm64/1900")) {
                    txt = txt.replace("Suites: iphoneos-arm64/1900", "Suites: 1900");
                    try (OutputStream out = new FileOutputStream(procursus)) {
                        out.write(txt.getBytes(StandardCharsets.UTF_8));
                    }
                    chmod(procursus, 0644);
                }
            } catch (IOException ignored) {
            }
        }
        File sileoSources = new File(jb, "etc/apt/sources.list.d/sileo.sources");
        if (sileoSources.isFile()) {
            try {
                String txt = new String(readAll(sileoSources), StandardCharsets.UTF_8);
                StringBuilder add = new StringBuilder();
                String[] defaultRepos = {
                    "https://ellekit.space/",
                    "https://dhinakg.github.io/repo/",
                };
                for (String repo : defaultRepos) {
                    if (!txt.contains(repo)) {
                        add.append("\nTypes: deb\nURIs: ").append(repo).append("\nSuites: ./\nComponents:\n");
                    }
                }
                if (add.length() > 0) {
                    String updated = (txt.endsWith("\n") ? txt : txt + "\n") + add;
                    try (OutputStream out = new FileOutputStream(sileoSources)) {
                        out.write(updated.getBytes(StandardCharsets.UTF_8));
                    }
                    chmod(sileoSources, 0644);
                }
            } catch (IOException ignored) {
            }
        }
        ensureSileoVirtualPackages(new File(jb, "Library/dpkg/status"));
        normalizeTweakInjectLayout(jb);

        // Stage the caller-authenticated package-service client (idroid-pkgclient) as
        // Sileo.app/giveMeRoot AND as the direct Sileo reboot/respring helpers
        // (sbreload/ldrestart/reboot/launchctl). Sileo invokes /var/jb/usr/bin/sbreload
        // directly without giveMeRoot as mobile, so a shell script calling killall cannot
        // signal SpringBoard; the native client routes directly through pkgd.sock with
        // LOCAL_PEERPID + Sileo parent verification.
        File pkgClient = new File(root, "usr/libexec/idroid-pkgclient");
        boolean stagedNativeReboot = false;
        if (pkgClient.isFile()) {
            try {
                byte[] clientBytes = readAll(pkgClient);
                writeWrapper(new File(jb, "usr/bin/sbreload"), clientBytes);
                writeWrapper(new File(jb, "usr/bin/ldrestart"), clientBytes);
                writeWrapper(new File(jb, "sbin/reboot"), clientBytes);
                writeWrapper(new File(jb, "usr/bin/launchctl"), clientBytes);
                writeWrapper(new File(jb, "usr/bin/uicache"), clientBytes);
                stagedNativeReboot = true;

                File jbSileo = new File(jb, "Applications/Sileo.app");
                if (jbSileo.isDirectory()) {
                    writeWrapper(new File(jbSileo, "giveMeRoot"), clientBytes);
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
                            writeWrapper(new File(sileoApp, "giveMeRoot"), clientBytes);
                        }
                    }
                }
            } catch (IOException e) {
                Log.w(TAG, "cannot stage idroid-pkgclient into Sileo.app", e);
            }
        }
        if (!stagedNativeReboot) {
            byte[] userspaceRebootHelper = (
                "#!/var/jb/bin/sh\n"
                + "export PATH=\"/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:$PATH\"\n"
                + "kill_proc() {\n"
                + "  name=\"$1\"\n"
                + "  if command -v killall >/dev/null 2>&1; then\n"
                + "    killall -9 \"$name\" 2>/dev/null || true\n"
                + "  fi\n"
                + "}\n"
                + "kill_proc Preferences\n"
                + "kill_proc SpringBoard\n"
                + "kill_proc Sileo\n"
                + "exit 0\n"
            ).getBytes(StandardCharsets.UTF_8);
            byte[] launchctlShim = (
                "#!/var/jb/bin/sh\n"
                + "case \"${1:-}\" in\n"
                + "  reboot) exec /var/jb/usr/bin/ldrestart ;;\n"
                + "  kickstart|stop) printf '%s' \"$*\" | grep -qi \"SpringBoard\" && exec /var/jb/usr/bin/sbreload ;;\n"
                + "esac\n"
                + "exit 0\n"
            ).getBytes(StandardCharsets.UTF_8);
            writeWrapper(new File(jb, "usr/bin/sbreload"), userspaceRebootHelper);
            writeWrapper(new File(jb, "usr/bin/ldrestart"), userspaceRebootHelper);
            writeWrapper(new File(jb, "sbin/reboot"), userspaceRebootHelper);
            writeWrapper(new File(jb, "usr/bin/launchctl"), launchctlShim);
        }
    }

    /**
     * ElleKit's preinst expects /var/jb/usr/lib/TweakInject to be the real directory and
     * /var/jb/Library/MobileSubstrate/DynamicLibraries to be a symlink to it. If a legacy
     * root had the reverse symlink (TweakInject -> DynamicLibraries), ElleKit's preinst
     * fails with "mv: ... are the same file". Normalize to the standard layout.
     */
    private static void normalizeTweakInjectLayout(File jb) {
        File tweakInject = new File(jb, "usr/lib/TweakInject");
        File dynLibs = new File(jb, "Library/MobileSubstrate/DynamicLibraries");
        try {
            if (!Files.isSymbolicLink(tweakInject.toPath())) return;
            String target = Os.readlink(tweakInject.getPath());
            if (!target.contains("DynamicLibraries")) return;
            if (!tweakInject.delete()) return;
            if (!tweakInject.mkdirs() && !tweakInject.isDirectory()) return;
            chmod(tweakInject, 0755);
            if (dynLibs.isDirectory() && !Files.isSymbolicLink(dynLibs.toPath())) {
                File[] children = dynLibs.listFiles();
                if (children != null) {
                    for (File child : children) {
                        File dst = new File(tweakInject, child.getName());
                        if (!child.renameTo(dst)) {
                            Log.w(TAG, "cannot move " + child.getName() + " into TweakInject");
                        }
                    }
                }
                if (dynLibs.delete()) {
                    Os.symlink("/var/jb/usr/lib/TweakInject", dynLibs.getPath());
                }
            }
        } catch (ErrnoException | RuntimeException e) {
            Log.w(TAG, "cannot normalize TweakInject layout", e);
        }
    }

    private static void ensureSileoVirtualPackages(File statusFile) {
        if (!statusFile.isFile()) return;
        try {
            String txt = new String(readAll(statusFile), StandardCharsets.UTF_8);
            String[][] pkgs = {
                {"firmware", "27.2.1", "Virtual iOS firmware version package"},
                {"cy+os.ios", "27.2.1", "Virtual iOS operating system package"},
                {"cy+cpu.arm64", "0", "Virtual arm64 CPU architecture package"},
                {"org.swift.libswift", "5.0", "Virtual Swift runtime package"},
                {"libkrw0-plugin", "1.0", "Virtual libkrw plugin placeholder"},
            };
            StringBuilder add = new StringBuilder();
            for (String[] pkg : pkgs) {
                if (!txt.contains("Package: " + pkg[0] + "\n")) {
                    add.append("\nPackage: ").append(pkg[0])
                       .append("\nStatus: install ok installed\nPriority: required\nSection: System\nMaintainer: iDroid\nArchitecture: iphoneos-arm64\nVersion: ")
                       .append(pkg[1])
                       .append("\nDescription: ").append(pkg[2]).append("\n");
                }
            }
            String updated = txt.replace(
                "Package: launchctl\nStatus: install ok installed\n",
                "Package: launchctl\nStatus: hold ok installed\n");
            // Pin launchctl to epoch 99 so Sileo's apt-get --allow-change-held-packages
            // does not overwrite the iOS 27 launchctl shim with Procursus's binary.
            updated = updated.replaceAll(
                "(?m)(^Package: launchctl\\n(?:[^\\n]+\\n)*?^Version: )(?!99:1\\.2\\.0-idroid$)[^\\n]+",
                "$199:1.2.0-idroid");
            boolean heldChanged = !updated.equals(txt);
            if (heldChanged) {
                try (OutputStream out = new FileOutputStream(statusFile)) {
                    out.write((updated + add).getBytes(StandardCharsets.UTF_8));
                }
            } else if (add.length() > 0) {
                try (OutputStream out = new FileOutputStream(statusFile, true)) {
                    out.write(add.toString().getBytes(StandardCharsets.UTF_8));
                }
            }
        } catch (IOException ignored) {
        }
    }

    private static void writeWrapper(File file, byte[] wrapper) {
        if (file.getParentFile() == null || !file.getParentFile().isDirectory()) return;
        try {
            if (Files.isSymbolicLink(file.toPath())) {
                file.delete();
            } else if (file.isFile() && file.length() == wrapper.length) {
                byte[] existing = readAll(file);
                if (Arrays.equals(existing, wrapper)) {
                    chmod(file, 0755);
                    return;
                }
            }
            try (OutputStream out = new FileOutputStream(file)) {
                out.write(wrapper);
            }
            chmod(file, 0755);
        } catch (IOException ignored) {
        }
    }

    private static void ensureFallbackShell(File root) {
        File helper = new File(root, "usr/libexec/idroid-sh");
        if (!helper.exists()) return;
        chmod(helper, 0755);
        File jbBin = new File(root, "private/var/jb/bin");
        jbBin.mkdirs();
        for (String name : new String[] {"sh", "bash"}) {
            File dst = new File(jbBin, name);
            if (!Files.exists(dst.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                try {
                    Os.symlink("/usr/libexec/idroid-sh", dst.getPath());
                } catch (ErrnoException e) {
                    Log.w(TAG, "cannot link fallback shell " + dst, e);
                }
            }
        }
        // dpkg maintainer scripts and generic POSIX scripts often invoke #!/bin/sh.
        File rootBin = new File(root, "bin");
        rootBin.mkdirs();
        File binSh = new File(rootBin, "sh");
        if (!Files.exists(binSh.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            try {
                Os.symlink("/var/jb/bin/sh", binSh.getPath());
            } catch (ErrnoException e) {
                Log.w(TAG, "cannot link /bin/sh", e);
            }
        }
    }

    private static void camera(Context c, File root) {
        File staging = new File(c.getFilesDir(), "camera-provider");
        if (copy(c, "assets/camera/", staging) == 0) return;
        try {
            // With a "Back Ultra Wide Camera": the back camera at its widest zoom (0.6x on a Galaxy S24 Ultra).
            org.json.JSONObject lenses = CameraLink.capabilities(c);
            File inventory = new File(c.getFilesDir(), "camera-capabilities.json");
            android.util.AtomicFile file = new android.util.AtomicFile(inventory);
            FileOutputStream out = file.startWrite();
            try {
                out.write(lenses.toString().getBytes(StandardCharsets.UTF_8));
                file.finishWrite(out);
            } catch (IOException e) {
                file.failWrite(out);
                throw e;
            }
            if (lenses.length() == 0) return;
            File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
            Process p = new ProcessBuilder(fwprep.getPath(), "camera", root.getPath(),
                    new File(staging, "ISP.mediacapture").getPath(), inventory.getPath())
                    .redirectErrorStream(true)
                    .redirectOutput(new File(c.getFilesDir(), "fwprep-camera.log")).start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) {
                p.destroyForcibly();
                Log.w(TAG, "Camera preparation timed out");
            } else if (p.exitValue() != 0) Log.w(TAG, "Camera preparation failed (files/fwprep-camera.log)");
        } catch (IOException | android.hardware.camera2.CameraAccessException | org.json.JSONException | SecurityException e) {
            Log.w(TAG, "Cannot prepare camera", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Follow Android's time zone. /var/db/timezone/localtime names the zone, as the firmware's
     * own Settings writes it (a link into /var/db/timezone/zoneinfo, which tzinit points at the
     * system's zone data). `fwprep data` makes a Data volume with UTC there; without this the
     * status bar's clock is the phone's less its offset from UTC. Set at every boot, so that a
     * zone Android changed to while the guest was off holds at the next. A zone the firmware's data
     * does not have leaves the link as it is.
     */
    private static void timeZone(File root, Device device) {
        String zone = java.util.TimeZone.getDefault().getID();
        if (!zone.matches("[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*")) return;
        if (!new File(root, "usr/share/zoneinfo.default/" + zone).isFile()) {
            Log.w(TAG, "Guest zone data has no " + zone + ": its time zone stays as it is");
            return;
        }
        String target = "/var/db/timezone/zoneinfo/" + zone;
        setTimeZoneLink(new File(root, "private/var/db/timezone/localtime"), target);
        // macOS seeds /etc/localtime as a separate link directly to US/Pacific.
        // The menu bar and date read that link even when the one above is current.
        if (device == Device.MAC) setTimeZoneLink(new File(root, "private/etc/localtime"), target);
    }

    private static void setTimeZoneLink(File link, String target) {
        try {
            if (target.equals(Os.readlink(link.getPath()))) return;
        } catch (ErrnoException e) {
            // No link yet, or not a link: made below.
        }
        try {
            File fresh = new File(link.getPath() + ".new");
            fresh.delete();
            link.getParentFile().mkdirs();
            android.system.Os.symlink(target, fresh.getPath());
            android.system.Os.rename(fresh.getPath(), link.getPath());
        } catch (android.system.ErrnoException e) {
            Log.w(TAG, "cannot set guest time zone at " + link, e);
        }
    }

    /**
     * The IOKit registry of this build's fwprep: `fwprep registry -root` makes it again when an
     * older one made it, from the device tree the root keeps, or, in a root installed before
     * it kept one, from the download's or by updating the existing registry in place.
     */
    private static void registry(Context c, File root) {
        File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
        if (!fwprep.exists()) return;
        File tree = new File(FirmwareDownload.dir(c), Device.current(c).deviceTree());
        java.util.List<String> cmd = new java.util.ArrayList<>(
                Arrays.asList(fwprep.getPath(), "registry", "-root", root.getPath()));
        if (tree.exists()) cmd.add(tree.getPath());
        try {
            Process p = new ProcessBuilder(cmd)
                    .redirectErrorStream(true)
                    .redirectOutput(new File(root.getParentFile(), "fwprep-registry.log"))
                    .start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) p.destroy();
            else if (p.exitValue() != 0) Log.w(TAG, "fwprep registry failed (files/fwprep-registry.log)");
        } catch (IOException e) {
            Log.w(TAG, "cannot make the registry again", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Core Animation composites into an 8-bit framebuffer: a managed preference of the user,
     * CAEnableDeepFramebuffer false, which `fwprep data` writes into a Data volume it makes, and
     * this into one made before.
     */
    private static void shallowFramebuffer(File root) {
        File f = new File(root, "private/var/Managed Preferences/mobile/.GlobalPreferences.plist");
        String key = "CAEnableDeepFramebuffer";
        try {
            if (f.exists() && new String(readAll(f), StandardCharsets.ISO_8859_1).contains(key)) return;
            if (!f.getParentFile().isDirectory() && !f.getParentFile().mkdirs()) throw new IOException("no " + f.getParent());
            String plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                    + "<plist version=\"1.0\">\n<dict>\n\t<key>" + key + "</key>\n\t<false/>\n</dict>\n</plist>\n";
            File fresh = new File(f.getPath() + ".new");
            try (OutputStream out = new FileOutputStream(fresh)) {
                out.write(plist.getBytes(StandardCharsets.UTF_8));
            }
            fresh.setReadable(true, false);
            if (!fresh.renameTo(f)) throw new IOException("cannot put " + f + " in place");
        } catch (IOException e) {
            Log.w(TAG, "cannot set the framebuffer's depth", e);
        }
    }

    /**
     * fwprep owns the job cache, which a firmware install replaces: `fwprep job` decides what
     * a root needs (an older prune version, a missing stamp, iDroid's jobs, the guest daemons
     * present) and changes nothing where it is current, so it runs before every boot.
     */
    private static void daemonJobs(Context c, File root) {
        if (!new File(root, "System/Library/xpc/launchd.plist").exists()
                && !new File(root, "System/Library/xpc/launchd.plist.orig").exists()) return;
        try {
            File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
            if (!fwprep.exists()) {
                Log.w(TAG, "no fwprep in this build: cannot register guest daemons");
                return;
            }
            Process p = new ProcessBuilder(fwprep.getPath(), "job", "-root", root.getPath())
                    .redirectErrorStream(true)
                    .redirectOutput(new File(root.getParentFile(), "fwprep-job.log"))
                    .start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) p.destroy();
            else if (p.exitValue() != 0) Log.w(TAG, "fwprep job failed (files/fwprep-job.log)");
        } catch (IOException e) {
            Log.w(TAG, "cannot register guest daemons", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Applies exact POSIX permissions (e.g. 0755 or 0644), propagating errors as IOException. */
    static void chmodStrict(File f, int mode) throws IOException {
        try {
            Os.chmod(f.getPath(), mode);
        } catch (ErrnoException e) {
            throw new IOException("chmod " + Integer.toOctalString(mode) + " " + f, e);
        }
    }

    /**
     * The package's files under `prefix` into `to`, where they differ; none: nothing.
     * Returns how many files the package has there (0 also when it cannot be read).
     */
    static int copy(Context c, String prefix, File to) {
        try {
            return BundleAssets.install(
                    new File(c.getApplicationInfo().sourceDir), prefix, to, true, GuestFiles::chmodStrict);
        } catch (IOException e) {
            Log.w(TAG, "cannot install " + prefix, e);
            return 0;
        }
    }

    // An APK built without the iOS SDK has no bundled files to update.
    static boolean differs(Context c, String prefix, File installed) throws IOException {
        try (ZipFile apk = new ZipFile(c.getApplicationInfo().sourceDir)) {
            for (Enumeration<? extends ZipEntry> all = apk.entries(); all.hasMoreElements(); ) {
                ZipEntry e = all.nextElement();
                if (e.isDirectory() || !e.getName().startsWith(prefix)) continue;
                File file = new File(installed, e.getName().substring(prefix.length()));
                if (!file.isFile() || file.length() != e.getSize()) return true;
                try (InputStream in = apk.getInputStream(e)) {
                    if (!Arrays.equals(readAll(in), readAll(file))) return true;
                }
            }
        }
        return false;
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        for (int n; (n = in.read(buf)) > 0; ) all.write(buf, 0, n);
        return all.toByteArray();
    }

    private static byte[] readAll(File f) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            return readAll(in);
        }
    }
}
