package org.liuzx.jce.provider.asymmetric.rsa;

import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import java.security.InvalidKeyException;
import java.security.Key;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * RSA Cipher SPI 的设备无关参数校验（TEST-01）。
 */
class RSACipherSpiNegativeTest {

    @Test
    void encryptRejectsNonRsaPublicKey() {
        RSACipherSpi spi = new RSACipherSpi.PKCS1();
        assertThrows(InvalidKeyException.class,
                () -> spi.engineInit(Cipher.ENCRYPT_MODE, notAnRsaKey(), null));
    }

    @Test
    void decryptRejectsNonSdfRsaPrivateKey() {
        RSACipherSpi spi = new RSACipherSpi.PKCS1();
        assertThrows(InvalidKeyException.class,
                () -> spi.engineInit(Cipher.DECRYPT_MODE, notAnRsaKey(), null));
    }

    @Test
    void rejectsUnsupportedOpmode() {
        RSACipherSpi spi = new RSACipherSpi.PKCS1();
        assertThrows(InvalidKeyException.class,
                () -> spi.engineInit(999, notAnRsaKey(), null));
    }

    private static Key notAnRsaKey() {
        return new Key() {
            @Override public String getAlgorithm() { return "SM4"; }
            @Override public String getFormat() { return null; }
            @Override public byte[] getEncoded() { return null; }
        };
    }
}
