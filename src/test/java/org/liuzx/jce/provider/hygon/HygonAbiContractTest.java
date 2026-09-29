package org.liuzx.jce.provider.hygon;

import com.sun.jna.Pointer;
import org.junit.jupiter.api.Test;
import org.liuzx.jce.jna.SDFLibrary;
import org.liuzx.jce.jna.structure.ECCSignature;
import org.liuzx.jce.jna.structure.ECCrefPublicKey;
import org.liuzx.jce.jna.structure.RSArefPublicKey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Offline ABI contract derived from the HG3X50 hysdf.h delivered with SVS. */
class HygonAbiContractTest {

    @Test
    void eccStructuresMatchHygonHeader() {
        assertEquals(132, new ECCrefPublicKey().size());
        assertEquals(128, new ECCSignature().size());
    }

    @Test
    void genericRsaBufferCanReceiveHygon2048PublicKey() {
        // Hygon writes bits + m[256] + e[256] (516 bytes). The provider's generic
        // structure is intentionally larger and its PACKED converter reads the
        // contiguous 2048-bit prefix without exposing a vendor type publicly.
        assertTrue(new RSArefPublicKey().size() >= 516);
    }

    @Test
    void minimalHygonSymbolsAreDeclaredOnInternalJnaInterface() throws Exception {
        assertMethod("SDF_OpenDevice", Pointer[].class);
        assertMethod("SDF_OpenSession", Pointer.class, Pointer[].class);
        assertMethod("SDF_GetPrivateKeyAccessRight", Pointer.class, int.class,
                byte[].class, int.class);
        assertMethod("SDF_ExportSignPublicKey_ECC", Pointer.class, int.class,
                ECCrefPublicKey.ByReference.class);
        assertNotNull(SDFLibrary.class.getMethod("SDF_InternalSign_ECC", Pointer.class,
                int.class, byte[].class, int.class, ECCSignature.ByReference.class));
        assertMethod("SDF_HashUpdate", Pointer.class, byte[].class, int.class);
        assertMethod("SDF_HashFinal", Pointer.class, byte[].class,
                com.sun.jna.ptr.IntByReference.class);
    }

    private void assertMethod(String name, Class<?>... arguments) throws Exception {
        assertNotNull(SDFLibrary.class.getMethod(name, arguments));
    }
}
