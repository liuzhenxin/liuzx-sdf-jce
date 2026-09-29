package org.liuzx.jce.provider.asymmetric.sm2;

import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import java.security.InvalidKeyException;
import java.security.Key;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SM2 Cipher SPI 的设备无关参数校验（TEST-01）。
 */
class SM2CipherSpiNegativeTest {

    @Test
    void encryptRejectsNonSm2Key() {
        SM2CipherSpi spi = new SM2CipherSpi();
        assertThrows(InvalidKeyException.class,
                () -> spi.engineInit(Cipher.ENCRYPT_MODE, notASm2Key(), null));
    }

    @Test
    void decryptRejectsNonSm2PrivateKey() {
        SM2CipherSpi spi = new SM2CipherSpi();
        assertThrows(InvalidKeyException.class,
                () -> spi.engineInit(Cipher.DECRYPT_MODE, notASm2Key(), null));
    }

    @Test
    void rejectsUnsupportedOpmode() {
        SM2CipherSpi spi = new SM2CipherSpi();
        assertThrows(InvalidKeyException.class,
                () -> spi.engineInit(999, notASm2Key(), null));
    }

    private static Key notASm2Key() {
        return new Key() {
            @Override public String getAlgorithm() { return "SM4"; }
            @Override public String getFormat() { return null; }
            @Override public byte[] getEncoded() { return null; }
        };
    }
}
