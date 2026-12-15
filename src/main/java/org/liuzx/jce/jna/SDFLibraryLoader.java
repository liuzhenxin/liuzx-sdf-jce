package org.liuzx.jce.jna;

import com.sun.jna.Native;
import org.liuzx.jce.provider.SDFConfig;

/**
 * Native-library selection policy kept separate from the JNA interface so it can be
 * tested without loading a real vendor library.
 */
final class SDFLibraryLoader {

    private static final String FALLBACK_LIBRARY_NAME = "sdcrypto4j";

    interface NativeLoader {
        SDFLibrary load(String path);
    }

    private SDFLibraryLoader() {
    }

    static SDFLibrary loadLibrary() {
        SDFLibrary library = loadLibrary(SDFConfig.getInstance(), path -> Native.load(path, SDFLibrary.class));
        return SDFCallTrace.wrapIfEnabled(library, System.err);
    }

    static SDFLibrary loadLibrary(SDFConfig config, NativeLoader loader) {
        String path = config.getDefaultLibraryPath();
        try {
            return loader.load(path);
        } catch (Throwable firstError) {
            System.err.println("[SDFLibrary] Native library load failed");
            if (!config.isLibraryFallbackEnabled()) {
                throw new RuntimeException(
                        "Failed to load SDF native library; short-name fallback is disabled",
                        sanitizedCause(firstError));
            }
            try {
                SDFLibrary library = loader.load(FALLBACK_LIBRARY_NAME);
                System.err.println("[SDFLibrary] Short-name fallback succeeded");
                return library;
            } catch (Throwable fallbackError) {
                System.err.println("[SDFLibrary] Short-name fallback failed");
                throw new RuntimeException(
                        "Failed to load SDF native library and short-name fallback",
                        sanitizedCause(firstError));
            }
        }
    }

    private static RuntimeException sanitizedCause(Throwable failure) {
        String type = failure == null ? "unknown" : failure.getClass().getSimpleName();
        return new RuntimeException("native loader failure: " + type);
    }
}
