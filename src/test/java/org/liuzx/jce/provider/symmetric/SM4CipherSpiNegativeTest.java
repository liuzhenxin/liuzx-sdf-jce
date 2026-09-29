package org.liuzx.jce.provider.symmetric;

import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.spec.AlgorithmParameterSpec;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SM4 Cipher SPI 的设备无关参数校验（TEST-01）。
 *
 * <p>直接实例化 SPI，避免依赖 JCE provider 认证（未签名 classes 下会失败）与真实设备。</p>
 */
class SM4CipherSpiNegativeTest {

    private static final SecretKeySpec KEY_16 = new SecretKeySpec(new byte[16], "SM4");

    @Test
    void rejectsNonSecretKey() {
        SM4CipherSpi spi = new SM4CipherSpi.CBC_PKCS5();
        assertThrows(InvalidKeyException.class,
                () -> spi.engineInit(Cipher.ENCRYPT_MODE, notASecretKey(), (AlgorithmParameterSpec) null, null));
    }

    @Test
    void rejectsUnknownParameterSpec() {
        SM4CipherSpi spi = new SM4CipherSpi.CBC_PKCS5();
        AlgorithmParameterSpec notIv = new AlgorithmParameterSpec() {
        };
        assertThrows(InvalidAlgorithmParameterException.class,
                () -> spi.engineInit(Cipher.ENCRYPT_MODE, KEY_16, notIv, null));
    }

    @Test
    void cbcRequiresIv() {
        SM4CipherSpi spi = new SM4CipherSpi.CBC_PKCS5();
        assertThrows(InvalidAlgorithmParameterException.class,
                () -> spi.engineInit(Cipher.ENCRYPT_MODE, KEY_16, (AlgorithmParameterSpec) null, null));
    }

    @Test
    void cbcRejectsWrongIvLength() {
        SM4CipherSpi spi = new SM4CipherSpi.CBC_PKCS5();
        assertThrows(InvalidAlgorithmParameterException.class,
                () -> spi.engineInit(Cipher.ENCRYPT_MODE, KEY_16, new IvParameterSpec(new byte[8]), null));
    }

    @Test
    void cbcAccepts16ByteIv() {
        SM4CipherSpi spi = new SM4CipherSpi.CBC_PKCS5();
        assertDoesNotThrow(() -> spi.engineInit(Cipher.ENCRYPT_MODE, KEY_16, new IvParameterSpec(new byte[16]), null));
    }

    private static Key notASecretKey() {
        return new Key() {
            @Override public String getAlgorithm() { return "RSA"; }
            @Override public String getFormat() { return null; }
            @Override public byte[] getEncoded() { return null; }
        };
    }
}
