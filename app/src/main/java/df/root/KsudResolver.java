package df.root;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;

/**
 * Locates the ksud executable an SU manager ships for its late-load install.
 *
 * KernelSU and most of its forks put the binary in nativeLibraryDir as
 * libksud.so.  SukiSU Nova renames it to a random lib*.so so that app scanners
 * do not recognize the manager, so such a binary has to be matched by content:
 * a PIE executable that carries the ksud command table.
 */
final class KsudResolver {

    private static final String WELL_KNOWN = "libksud.so";

    /* ksud is a ~7 MB Rust binary, nothing this small can be it. */
    private static final long MIN_SIZE = 1L << 20;
    private static final long MAX_SIZE = 64L << 20;

    /* Subcommand only the ksud CLI contains. */
    private static final byte[] MARKER = "late-load".getBytes(StandardCharsets.US_ASCII);

    private static final int ET_DYN   = 3;
    private static final int PT_INTERP = 3;

    private KsudResolver() {}

    /**
     * The ksud binary shipped by the app whose native library dir is given, or
     * null when that app is no SU manager.
     */
    static File find(String nativeLibraryDir) {
        if (nativeLibraryDir == null) return null;
        File dir = new File(nativeLibraryDir);
        File wellKnown = new File(dir, WELL_KNOWN);
        if (wellKnown.isFile()) return wellKnown;

        File[] files = dir.listFiles();
        if (files == null) return null;
        for (File f : files)
            if (isKsud(f)) return f;
        return null;
    }

    private static boolean isKsud(File f) {
        long size = f.length();
        if (!f.isFile() || size < MIN_SIZE || size > MAX_SIZE) return false;
        try {
            return isPieExecutable(f) && containsMarker(f);
        } catch (IOException e) {
            return false;
        }
    }

    /* ksud is built as an executable, so it has a PT_INTERP segment pointing at
     * the linker; ordinary .so files in a native library dir do not. */
    private static boolean isPieExecutable(File f) throws IOException {
        byte[] head = new byte[64];
        try (RandomAccessFile raf = new RandomAccessFile(f, "r")) {
            if (raf.read(head) < head.length) return false;
            if (head[0] != 0x7f || head[1] != 'E' || head[2] != 'L' || head[3] != 'F') return false;
            if (u16(head, 16) != ET_DYN) return false;

            boolean is64 = head[4] == 2;
            long phoff     = is64 ? u64(head, 32) : u32(head, 28);
            int  phentsize = is64 ? u16(head, 54) : u16(head, 42);
            int  phnum     = is64 ? u16(head, 56) : u16(head, 44);
            if (phentsize < 4 || phnum <= 0) return false;

            byte[] ph = new byte[4];
            for (int i = 0; i < phnum; i++) {
                raf.seek(phoff + (long) i * phentsize);
                if (raf.read(ph) < ph.length) return false;
                if (u32(ph, 0) == PT_INTERP) return true;
            }
            return false;
        }
    }

    private static boolean containsMarker(File f) throws IOException {
        int chunk = 64 * 1024;
        byte[] buf = new byte[chunk + MARKER.length];
        int keep = 0;
        try (InputStream in = new FileInputStream(f)) {
            for (;;) {
                int n = in.read(buf, keep, chunk);
                if (n <= 0) return false;
                int len = keep + n;
                for (int i = 0; i + MARKER.length <= len; i++)
                    if (matches(buf, i)) return true;
                keep = MARKER.length - 1;
                System.arraycopy(buf, len - keep, buf, 0, keep);
            }
        }
    }

    private static boolean matches(byte[] buf, int off) {
        for (int i = 0; i < MARKER.length; i++)
            if (buf[off + i] != MARKER[i]) return false;
        return true;
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8);
    }

    private static long u32(byte[] b, int off) {
        return (u16(b, off) | ((long) u16(b, off + 2) << 16)) & 0xffffffffL;
    }

    private static long u64(byte[] b, int off) {
        return u32(b, off) | (u32(b, off + 4) << 32);
    }
}
