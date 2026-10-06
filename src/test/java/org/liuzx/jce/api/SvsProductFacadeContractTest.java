package org.liuzx.jce.api;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** 产品门面回归；测试生成的内存密钥仅证明摘要编码，不作为 SDF 真机证据。 */
class SvsProductFacadeContractTest {
    @Test
    void implementationOverridesProductMethodsRatherThanInheritingUnsupportedDefaults() throws Exception {
        assertEquals(byte[].class, SdfDeviceImpl.class.getDeclaredMethod(
                "exportSignPublicKey", int.class, String.class).getReturnType());
        assertEquals(byte[].class, SdfDeviceImpl.class.getDeclaredMethod(
                "signRsaDigest", int.class, byte[].class, char[].class).getReturnType());
        assertEquals(boolean.class, SdfDeviceImpl.class.getDeclaredMethod(
                "rsaDigestSigningSupported").getReturnType());
    }

    @Test
    void closedDeviceRejectsEveryNewProductOperation() {
        SdfDevice device = new SdfDeviceImpl();
        device.close();
        assertThrows(IllegalStateException.class, () -> device.exportSignPublicKey(1, "RSA"));
        assertThrows(IllegalStateException.class, () -> device.exportSignPublicKey(1, "SM2"));
        assertThrows(IllegalStateException.class, () -> device.signRsaDigest(1, new byte[32], null));
        assertThrows(IllegalStateException.class, device::rsaDigestSigningSupported);
    }

    @Test
    void rsaDigestInputFailureIdentifiesTheRsaOperation() {
        SdfException failure = assertThrows(SdfException.class,
                () -> SdfDeviceImpl.rsaDigestBlock(new byte[31], 256));
        assertEquals("signRsaDigest", failure.operation());
        assertEquals(SdfErrorCategory.OPERATION_FAILED, failure.category());
    }

    @Test
    void encodedDigestSignatureVerifiesUsingIndependentJdkAndRejectsChangedMessage() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair fixture = generator.generateKeyPair();
        byte[] message = "SVS prehashed RSA fixture".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(message);
        byte[] block = SdfDeviceImpl.rsaDigestBlock(digest, 256);
        RSAPrivateKey privateFixture = (RSAPrivateKey) fixture.getPrivate();
        byte[] integer = new BigInteger(1, block).modPow(privateFixture.getPrivateExponent(),
                privateFixture.getModulus()).toByteArray();
        byte[] signature = new byte[256];
        int length = Math.min(integer.length, signature.length);
        System.arraycopy(integer, integer.length - length, signature, signature.length - length, length);
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(fixture.getPublic());
        verifier.update(message);
        assertTrue(verifier.verify(signature), "DigestInfo 与 PKCS#1 编码必须被独立实现接受");
        byte[] changed = Arrays.copyOf(message, message.length);
        changed[0] ^= 1;
        verifier.update(changed);
        assertFalse(verifier.verify(signature));
    }
}
