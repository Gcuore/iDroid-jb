// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;
import android.webkit.MimeTypeMap;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.Locale;

/**
 * Exposes each installed iDroid system image (iPhone, iPad, iPad Pro, Mac, Watch) as a separate
 * root in Android's Files app (Storage Access Framework), allowing direct inspection and editing
 * of guest rootfs files, /var/mobile, /var/jb, and logs without root or ADB.
 */
public final class IDroidDocumentsProvider extends DocumentsProvider {
    static final String AUTHORITY = "dev.idroid.panel.documents";

    private static final String[] DEFAULT_ROOT_PROJECTION = {
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_FLAGS,
            Root.COLUMN_ICON,
            Root.COLUMN_TITLE,
            Root.COLUMN_SUMMARY,
            Root.COLUMN_DOCUMENT_ID,
            Root.COLUMN_AVAILABLE_BYTES,
    };

    private static final String[] DEFAULT_DOCUMENT_PROJECTION = {
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
            Document.COLUMN_SIZE,
    };

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor queryRoots(String[] projection) {
        Context ctx = getContext();
        MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_ROOT_PROJECTION);
        if (ctx == null) return result;

        boolean any = false;
        for (Device d : Device.listed()) {
            if (!d.installed(ctx)) continue;
            File home = d.home(ctx);
            if (!home.isDirectory()) continue;
            any = true;
            addRoot(result, d, home);
        }
        if (!any) {
            Device cur = Device.current(ctx);
            File home = cur.home(ctx);
            if (home.isDirectory()) addRoot(result, cur, home);
        }
        return result;
    }

    private void addRoot(MatrixCursor result, Device d, File home) {
        String rootId = rootIdFor(d);
        MatrixCursor.RowBuilder row = result.newRow();
        row.add(Root.COLUMN_ROOT_ID, rootId);
        row.add(Root.COLUMN_FLAGS, Root.FLAG_SUPPORTS_CREATE | Root.FLAG_SUPPORTS_IS_CHILD | Root.FLAG_LOCAL_ONLY);
        row.add(Root.COLUMN_ICON, R.mipmap.ic_launcher);
        row.add(Root.COLUMN_TITLE, "iDroid · " + d.name);
        row.add(Root.COLUMN_SUMMARY, d.system + " " + d.version + " (" + d.model + ")");
        row.add(Root.COLUMN_DOCUMENT_ID, docIdFor(rootId, ""));
        row.add(Root.COLUMN_AVAILABLE_BYTES, home.getUsableSpace());
    }

    @Override
    public Cursor queryDocument(String documentId, String[] projection) throws FileNotFoundException {
        MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION);
        File f = fileForDocumentId(documentId);
        includeFile(result, documentId, f);
        return result;
    }

    @Override
    public Cursor queryChildDocuments(String parentDocumentId, String[] projection, String sortOrder)
            throws FileNotFoundException {
        MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION);
        File parent = fileForDocumentId(parentDocumentId);
        if (!parent.isDirectory()) return result;
        String[] parts = splitDocId(parentDocumentId);
        String rootId = parts[0];
        String relBase = parts[1];
        File[] children = parent.listFiles();
        if (children == null) return result;
        java.util.Arrays.sort(children, (a, b) -> {
            if (a.isDirectory() != b.isDirectory()) return a.isDirectory() ? -1 : 1;
            return a.getName().compareToIgnoreCase(b.getName());
        });
        boolean hideSiblingDevices = "img_phone".equals(rootId) && relBase.isEmpty();
        for (File child : children) {
            if (hideSiblingDevices && isOtherDeviceSubdir(child.getName())) continue;
            String rel = relBase.isEmpty() ? child.getName() : relBase + "/" + child.getName();
            includeFile(result, docIdFor(rootId, rel), child);
        }
        return result;
    }

    private static boolean isOtherDeviceSubdir(String name) {
        return "watch".equals(name) || "pad".equals(name)
                || "ipad11".equals(name) || "ipad12".equals(name)
                || "mac".equals(name);
    }

    @Override
    public ParcelFileDescriptor openDocument(String documentId, String mode, CancellationSignal signal)
            throws FileNotFoundException {
        File f = fileForDocumentId(documentId);
        int accessMode = ParcelFileDescriptor.parseMode(mode);
        return ParcelFileDescriptor.open(f, accessMode);
    }

    @Override
    public String createDocument(String parentDocumentId, String mimeType, String displayName)
            throws FileNotFoundException {
        File parent = fileForDocumentId(parentDocumentId);
        if (!parent.isDirectory()) throw new FileNotFoundException("Not a directory: " + parentDocumentId);
        String safe = sanitizeName(displayName);
        File target = uniqueChild(parent, safe);
        boolean isDir = Document.MIME_TYPE_DIR.equals(mimeType);
        try {
            boolean ok = isDir ? target.mkdir() : target.createNewFile();
            if (!ok) throw new FileNotFoundException("Could not create " + target.getName());
        } catch (IOException e) {
            throw new FileNotFoundException("Create failed: " + e.getMessage());
        }
        String[] parts = splitDocId(parentDocumentId);
        String rel = parts[1].isEmpty() ? target.getName() : parts[1] + "/" + target.getName();
        return docIdFor(parts[0], rel);
    }

    @Override
    public void deleteDocument(String documentId) throws FileNotFoundException {
        File target = fileForDocumentId(documentId);
        String[] parts = splitDocId(documentId);
        if (parts[1].isEmpty()) throw new FileNotFoundException("Cannot delete root directory");
        if (!deleteRecursive(target)) {
            throw new FileNotFoundException("Failed to delete " + documentId);
        }
    }

    @Override
    public String renameDocument(String documentId, String displayName) throws FileNotFoundException {
        File src = fileForDocumentId(documentId);
        String[] parts = splitDocId(documentId);
        if (parts[1].isEmpty()) throw new FileNotFoundException("Cannot rename root directory");
        File parent = src.getParentFile();
        if (parent == null) throw new FileNotFoundException("No parent for " + documentId);
        String safe = sanitizeName(displayName);
        File dst = new File(parent, safe);
        if (dst.exists()) throw new FileNotFoundException("Already exists: " + safe);
        if (!src.renameTo(dst)) throw new FileNotFoundException("Rename failed");
        int slash = parts[1].lastIndexOf('/');
        String newRel = slash >= 0 ? parts[1].substring(0, slash + 1) + safe : safe;
        return docIdFor(parts[0], newRel);
    }

    @Override
    public String moveDocument(String sourceDocumentId, String sourceParentDocumentId, String targetParentDocumentId)
            throws FileNotFoundException {
        File src = fileForDocumentId(sourceDocumentId);
        File dstDir = fileForDocumentId(targetParentDocumentId);
        if (!dstDir.isDirectory()) throw new FileNotFoundException("Target is not a directory");
        String[] srcParts = splitDocId(sourceDocumentId);
        String[] dstParts = splitDocId(targetParentDocumentId);
        if (srcParts[1].isEmpty()) throw new FileNotFoundException("Cannot move root directory");
        File dst = uniqueChild(dstDir, src.getName());
        if (!src.renameTo(dst)) throw new FileNotFoundException("Move failed");
        String newRel = dstParts[1].isEmpty() ? dst.getName() : dstParts[1] + "/" + dst.getName();
        return docIdFor(dstParts[0], newRel);
    }

    @Override
    public boolean isChildDocument(String parentDocumentId, String documentId) {
        if (parentDocumentId == null || documentId == null) return false;
        String[] p = splitDocId(parentDocumentId);
        String[] c = splitDocId(documentId);
        if (!p[0].equals(c[0])) return false;
        if (p[1].isEmpty()) return !c[1].isEmpty();
        return c[1].startsWith(p[1] + "/");
    }

    @Override
    public String getDocumentType(String documentId) throws FileNotFoundException {
        File f = fileForDocumentId(documentId);
        return mimeTypeFor(f);
    }

    private void includeFile(MatrixCursor result, String docId, File f) {
        int flags = 0;
        if (f.isDirectory()) {
            if (f.canWrite()) flags |= Document.FLAG_DIR_SUPPORTS_CREATE;
        } else {
            if (f.canWrite()) flags |= Document.FLAG_SUPPORTS_WRITE;
        }
        String[] parts = splitDocId(docId);
        if (!parts[1].isEmpty() && f.getParentFile() != null && f.getParentFile().canWrite()) {
            flags |= Document.FLAG_SUPPORTS_DELETE | Document.FLAG_SUPPORTS_RENAME | Document.FLAG_SUPPORTS_MOVE;
        }
        String displayName = parts[1].isEmpty() ? rootDisplayName(parts[0]) : f.getName();
        MatrixCursor.RowBuilder row = result.newRow();
        row.add(Document.COLUMN_DOCUMENT_ID, docId);
        row.add(Document.COLUMN_DISPLAY_NAME, displayName);
        row.add(Document.COLUMN_SIZE, f.isDirectory() ? 0L : f.length());
        row.add(Document.COLUMN_MIME_TYPE, mimeTypeFor(f));
        row.add(Document.COLUMN_LAST_MODIFIED, f.lastModified());
        row.add(Document.COLUMN_FLAGS, flags);
    }

    private String rootDisplayName(String rootId) {
        Device d = deviceForRootId(rootId);
        return d != null ? d.name : rootId;
    }

    private static String rootIdFor(Device d) {
        return "img_" + d.name().toLowerCase(Locale.US);
    }

    private static Device deviceForRootId(String rootId) {
        if (rootId == null || !rootId.startsWith("img_")) return null;
        String key = rootId.substring(4).toUpperCase(Locale.US);
        try {
            return Device.valueOf(key);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String docIdFor(String rootId, String rel) {
        return rootId + ":" + rel;
    }

    private static String[] splitDocId(String docId) {
        int idx = docId.indexOf(':');
        if (idx < 0) return new String[] {docId, ""};
        return new String[] {docId.substring(0, idx), docId.substring(idx + 1)};
    }

    private File fileForDocumentId(String documentId) throws FileNotFoundException {
        Context ctx = getContext();
        if (ctx == null || documentId == null) throw new FileNotFoundException("Invalid document ID");
        String[] parts = splitDocId(documentId);
        Device d = deviceForRootId(parts[0]);
        if (d == null) throw new FileNotFoundException("Unknown root: " + parts[0]);
        File rootDir = d.home(ctx);
        String rel = parts[1];
        File f = rel.isEmpty() ? rootDir : new File(rootDir, rel);
        try {
            String rootCanon = rootDir.getCanonicalPath();
            String canon = f.getCanonicalPath();
            if (!canon.equals(rootCanon) && !canon.startsWith(rootCanon + File.separator)) {
                throw new FileNotFoundException("Path escapes root: " + documentId);
            }
        } catch (IOException e) {
            throw new FileNotFoundException("Cannot resolve " + documentId);
        }
        if (!f.exists()) throw new FileNotFoundException("Not found: " + documentId);
        return f;
    }

    private static String sanitizeName(String name) throws FileNotFoundException {
        if (name == null) throw new FileNotFoundException("Empty name");
        String s = name.trim().replace('/', '_').replace('\0', '_');
        if (s.isEmpty() || ".".equals(s) || "..".equals(s)) {
            throw new FileNotFoundException("Invalid name: " + name);
        }
        return s;
    }

    private static File uniqueChild(File parent, String name) {
        File f = new File(parent, name);
        if (!f.exists()) return f;
        int dot = name.lastIndexOf('.');
        String stem = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot) : "";
        for (int n = 1; n < 1000; n++) {
            File cand = new File(parent, stem + " (" + n + ")" + ext);
            if (!cand.exists()) return cand;
        }
        return new File(parent, stem + "_" + System.currentTimeMillis() + ext);
    }

    private static boolean deleteRecursive(File f) {
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) {
                for (File c : children) {
                    if (!deleteRecursive(c)) return false;
                }
            }
        }
        return f.delete();
    }

    private static String mimeTypeFor(File f) {
        if (f.isDirectory()) return Document.MIME_TYPE_DIR;
        String name = f.getName();
        int dot = name.lastIndexOf('.');
        if (dot > 0 && dot < name.length() - 1) {
            String ext = name.substring(dot + 1).toLowerCase(Locale.US);
            String mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
            if (mime != null) return mime;
        }
        return "application/octet-stream";
    }
}
