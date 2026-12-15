package org.liuzx.jce.demo;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class JceUsageDemoTest {

    private final ByteArrayOutputStream output = new ByteArrayOutputStream();
    private final ByteArrayOutputStream errors = new ByteArrayOutputStream();

    @Test
    void helpDoesNotRequireAnSdfDevice() {
        assertEquals(0, run("--help"));
        assertTrue(output.toString().contains("rsa-sign-internal <key-index>"));
        assertTrue(output.toString().contains("sm2-external"));
        assertTrue(output.toString().contains("sm4-cbc"));
        assertTrue(output.toString().contains("LIUZX_DEMO_PIN"));
        assertEquals("", errors.toString());
    }

    @Test
    void unknownCommandAndUnexpectedArgumentsFailWithUsageStatus() {
        assertEquals(2, run("unknown"));
        assertEquals(2, run("sm3", "extra"));
        assertEquals(2, run("--help", "extra"));
        assertTrue(errors.toString().contains("Unknown demo command"));
        assertTrue(errors.toString().contains("Wrong number of demo arguments"));
        assertEquals("", output.toString());
    }

    @Test
    void internalCommandsRequireExactlyOnePositiveIndex() {
        for (String command : new String[] {"rsa-sign-internal", "sm2-sign-internal", "sm4-cbc-internal"}) {
            assertEquals(2, run(command));
            assertEquals(2, run(command, "1", "extra"));
            for (String index : new String[] {"0", "-1", "abc", "2147483648"}) {
                assertEquals(2, run(command, index), command + " " + index);
            }
        }
        assertTrue(errors.toString().contains("Key index must be a positive integer"));
        assertEquals("", output.toString());
    }

    @Tag("hardware")
    @Test
    void coreExamplesRunAgainstTheConfiguredDevice() {
        assertEquals(0, run("all"), errors::toString);
        String result = output.toString();
        assertTrue(result.contains("RSA external SHA256withRSA sign / verify"));
        assertTrue(result.contains("RSA/ECB/PKCS1Padding encrypt / decrypt"));
        assertTrue(result.contains("SM2 external SM3withSM2 sign / verify"));
        assertTrue(result.contains("SM2 encrypt / decrypt"));
        assertTrue(result.contains("SM3(abc) = 66C7F0F4"));
        assertTrue(result.contains("SM4/ECB/PKCS5Padding encrypt / decrypt"));
        assertTrue(result.contains("SM4/CBC/PKCS5Padding encrypt / decrypt"));
    }

    @Tag("hardware")
    @Test
    void configuredInternalRsaKeySignsAndVerifies() {
        runInternalSigning("LIUZX_DEMO_RSA_SIGN_INDEX", "rsa-sign-internal", "RSA internal SHA256withRSA");
    }

    @Tag("hardware")
    @Test
    void configuredInternalSm2KeySignsAndVerifies() {
        runInternalSigning("LIUZX_DEMO_SM2_SIGN_INDEX", "sm2-sign-internal", "SM2 internal SM3withSM2");
    }

    private void runInternalSigning(String indexEnv, String command, String expected) {
        String index = System.getenv(indexEnv);
        assumeTrue(index != null && !index.isEmpty(), indexEnv + " is required for this test");
        assertEquals(0, run(command, index), errors::toString);
        assertTrue(output.toString().contains(expected + " sign / verify"));
    }

    private int run(String... args) {
        return JceUsageDemo.run(args, new PrintStream(output), new PrintStream(errors));
    }
}
