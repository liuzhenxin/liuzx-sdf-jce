package org.liuzx.jce.jna;

import java.io.PrintStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/** Opt-in diagnostics. Never format arguments, handles, buffers or native exception messages. */
final class SDFCallTrace {
    private SDFCallTrace() {
    }

    static SDFLibrary wrapIfEnabled(SDFLibrary library, PrintStream output) {
        if (!Boolean.getBoolean("liuzx.sdf.trace")) {
            return library;
        }
        return (SDFLibrary) Proxy.newProxyInstance(SDFLibrary.class.getClassLoader(),
                new Class<?>[]{SDFLibrary.class}, (proxy, method, args) -> {
                    if (method.getDeclaringClass() == Object.class) {
                        switch (method.getName()) {
                            case "equals": return proxy == args[0];
                            case "hashCode": return System.identityHashCode(proxy);
                            default: return "SDFLibrary (traced)";
                        }
                    }
                    long start = System.nanoTime();
                    try {
                        int rv = (Integer) method.invoke(library, args);
                        long micros = TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - start);
                        output.printf(Locale.ROOT, "[sdf] %s rv=0x%08X elapsed_us=%d%n", method.getName(), rv, micros);
                        return rv;
                    } catch (InvocationTargetException error) {
                        long micros = TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - start);
                        output.printf(Locale.ROOT, "[sdf] %s exception=%s elapsed_us=%d%n",
                                method.getName(), error.getCause().getClass().getSimpleName(), micros);
                        throw error.getCause();
                    }
                });
    }
}
