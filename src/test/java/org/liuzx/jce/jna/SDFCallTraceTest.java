package org.liuzx.jce.jna;

import com.sun.jna.Pointer;
import org.junit.jupiter.api.Test;
import org.liuzx.jce.provider.exception.SDFErrorConstants;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Proxy;

import static org.junit.jupiter.api.Assertions.*;

class SDFCallTraceTest {
    @Test
    void traceIsOptInAndPreservesResultsWithoutExposingArgumentsOrExceptionMessages() {
        UnsatisfiedLinkError missing = new UnsatisfiedLinkError("sensitive vendor details");
        SDFLibrary library = (SDFLibrary) Proxy.newProxyInstance(SDFLibrary.class.getClassLoader(),
                new Class<?>[]{SDFLibrary.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "SDF_OpenSession":
                            ((Pointer[]) args[1])[0] = new Pointer(123456);
                            return 0;
                        case "SDF_DestroyKey":
                            return SDFErrorConstants.SDR_COMMFAIL;
                        default:
                            throw missing;
                    }
                });
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(buffer);
        String previous = System.clearProperty("liuzx.sdf.trace");
        try {
            assertSame(library, SDFCallTrace.wrapIfEnabled(library, out));
            System.setProperty("liuzx.sdf.trace", "true");
            SDFLibrary traced = SDFCallTrace.wrapIfEnabled(library, out);
            Pointer[] session = new Pointer[1];
            assertEquals(0, traced.SDF_OpenSession(null, session));
            assertEquals(123456, Pointer.nativeValue(session[0]));
            assertEquals(SDFErrorConstants.SDR_COMMFAIL, traced.SDF_DestroyKey(session[0], new Pointer(42)));
            assertSame(missing, assertThrows(UnsatisfiedLinkError.class,
                    () -> traced.SDF_OpenDeviceWithPath("private/path", new Pointer[1])));
            String[] lines = buffer.toString().trim().split("\\R");
            assertEquals(3, lines.length);
            assertTrue(lines[0].matches("\\[sdf] SDF_OpenSession rv=0x00000000 elapsed_us=\\d+"));
            assertTrue(lines[1].matches("\\[sdf] SDF_DestroyKey rv=0x01000003 elapsed_us=\\d+"));
            assertTrue(lines[2].matches("\\[sdf] SDF_OpenDeviceWithPath exception=UnsatisfiedLinkError elapsed_us=\\d+"));
        } finally {
            if (previous == null) {
                System.clearProperty("liuzx.sdf.trace");
            } else {
                System.setProperty("liuzx.sdf.trace", previous);
            }
        }
    }
}
