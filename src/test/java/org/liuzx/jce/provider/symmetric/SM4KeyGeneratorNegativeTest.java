package org.liuzx.jce.provider.symmetric;

import org.junit.jupiter.api.Test;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidParameterException;
import java.security.spec.AlgorithmParameterSpec;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SM4 KeyGenerator 的设备无关参数校验（TEST-01）。
 */
class SM4KeyGeneratorNegativeTest {

    @Test
    void rejectsNon128KeySizes() {
        SM4KeyGenerator generator = new SM4KeyGenerator();
        assertThrows(InvalidParameterException.class, () -> generator.engineInit(56, null));
        assertThrows(InvalidParameterException.class, () -> generator.engineInit(256, null));
    }

    @Test
    void accepts128KeySize() {
        SM4KeyGenerator generator = new SM4KeyGenerator();
        assertDoesNotThrow(() -> generator.engineInit(128, null));
    }

    @Test
    void rejectsAlgorithmParameterSpec() {
        SM4KeyGenerator generator = new SM4KeyGenerator();
        AlgorithmParameterSpec params = new AlgorithmParameterSpec() {
        };
        assertThrows(InvalidAlgorithmParameterException.class, () -> generator.engineInit(params, null));
    }
}
