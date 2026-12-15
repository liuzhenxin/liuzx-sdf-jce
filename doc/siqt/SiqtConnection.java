import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import org.liuzx.jce.jna.SDFLibrary;
import org.liuzx.jce.jna.structure.DEVICEINFO;
import org.liuzx.jce.provider.exception.SDFException;
import org.liuzx.jce.provider.session.SDFSession;
import org.liuzx.jce.provider.session.SDFSessionManager;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.IntSupplier;

/** Standalone Java 8 example. Uses the deployed JAR's session manager and JNA interface. */
public final class SiqtConnection {
    private static final int SM4_MAC = 0x00000410;

    private SiqtConnection() {
    }

    public static void main(String[] args) {
        boolean mac = args.length == 1 && "--mac".equals(args[0]);
        if (args.length != 0 && !mac) {
            throw new IllegalArgumentException("Usage: SiqtConnection [--mac]");
        }

        // Set the library, vendor config and pool properties before this first access.
        SDFSessionManager manager = SDFSessionManager.getInstance();
        try {
            // First borrow opens the device and initializes the pool.
            try (SDFSession session = manager.borrowSession()) {
                checked(session, "SDF_GetDeviceInfo",
                        () -> session.readDeviceInfo(new DEVICEINFO.ByReference()));
                if (mac) {
                    calculateOnce(manager.getSdfLibrary(), session);
                }
            } // Return a healthy session, or let the manager discard a broken one.
            System.out.println("OK");
        } finally {
            // Only for a standalone process. In a service, wait until application shutdown.
            manager.shutdown();
        }
    }

    static void calculateOnce(SDFLibrary sdf, SDFSession session) {
        Pointer h = session.getSessionHandle();
        byte[] raw = new byte[16];
        Pointer[] key = new Pointer[1];
        try {
            checked(session, "SDF_GenerateRandom", () -> sdf.SDF_GenerateRandom(h, raw.length, raw));
            checked(session, "SDF_ImportKey", () -> sdf.SDF_ImportKey(h, raw, raw.length, key));
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
        if (key[0] == null || Pointer.nativeValue(key[0]) == 0L) {
            throw new IllegalStateException("SDF_ImportKey returned an empty key handle");
        }

        // Resource order keeps the session open during cleanup. If both calls fail,
        // Java retains the MAC error and attaches the cleanup error as suppressed.
        try (AutoCloseableKey ignored = () -> checked(session, "SDF_DestroyKey",
                () -> sdf.SDF_DestroyKey(h, key[0]))) {
            byte[] input = "sdf-smoke-mac-16".getBytes(StandardCharsets.US_ASCII);
            byte[] tag = new byte[16];
            IntByReference size = new IntByReference(tag.length);
            checked(session, "SDF_CalculateMAC", () -> sdf.SDF_CalculateMAC(
                    h, key[0], SM4_MAC, new byte[16], input, input.length, tag, size));
            if (size.getValue() <= 0 || size.getValue() > tag.length) {
                throw new IllegalStateException("Invalid MAC length");
            }
        }
    }

    private interface AutoCloseableKey extends AutoCloseable {
        @Override
        void close();
    }

    private static void checked(SDFSession session, String operation, IntSupplier call) {
        long start = System.nanoTime();
        int rv = call.getAsInt();
        long us = (System.nanoTime() - start) / 1000;
        session.checkResult(rv);
        System.out.printf("%s rv=0x%08X elapsed_us=%d%n", operation, rv, us);
        if (rv != 0) {
            throw new SDFException(operation, rv);
        }
    }
}
