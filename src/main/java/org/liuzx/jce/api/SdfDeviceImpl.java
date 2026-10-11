package org.liuzx.jce.api;

import org.liuzx.jce.jna.SDFLibrary;
import org.liuzx.jce.jna.structure.ECCSignature;
import org.liuzx.jce.jna.structure.ECCrefPublicKey;
import org.liuzx.jce.provider.asymmetric.rsa.RSAInternalKeyGenParameterSpec;
import org.liuzx.jce.provider.asymmetric.rsa.SDFRSAPrivateKey;
import org.liuzx.jce.provider.asymmetric.sm2.SM2InternalKeyGenParameterSpec;
import org.liuzx.jce.provider.asymmetric.sm2.SM2PrivateKey;
import org.liuzx.jce.provider.asymmetric.sm2.SM2SignatureSpi;
import org.liuzx.jce.provider.session.SDFSession;
import org.liuzx.jce.provider.session.SDFSessionManager;
import org.liuzx.jce.provider.util.ASN1Util;
import org.liuzx.jce.provider.util.DeviceInfoUtil;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * {@link SdfDevice} 的包私有实现。
 *
 * <p>门面内部可以使用 JNA 与 Provider 内部类型；公开签名只暴露 JDK 类型。设备序列号、
 * 原生句柄与 PIN 都不会进入任何字段。</p>
 */
final class SdfDeviceImpl implements SdfDevice {

    private static final String PROVIDER_NAME = org.liuzx.jce.provider.LiuZXProvider.PROVIDER_NAME;

    private final SDFSessionManager sessionManager;
    private final AtomicBoolean closed = new AtomicBoolean(false);

    SdfDeviceImpl(SDFSessionManager sessionManager) {
        if (sessionManager == null) {
            throw new IllegalArgumentException("sessionManager must not be null");
        }
        this.sessionManager = sessionManager;
    }

    /** 供无硬件环境测试的包私有构造器，只用于验证关闭状态机。 */
    SdfDeviceImpl() {
        this.sessionManager = null;
    }

    /** 供无硬件环境测试的开/关状态探测。 */
    boolean isClosed() {
        return closed.get();
    }

    @Override
    public SdfDeviceInfo deviceInfo() {
        ensureOpen();
        try {
            DeviceInfoUtil.DeviceInfo info = DeviceInfoUtil.getDeviceInfo();
            return new SdfDeviceInfo(
                    info.getIssuerName(),
                    info.getDeviceName(),
                    modelClassOf(info.getDeviceName()),
                    info.getDeviceVersion(),
                    info.getStandardVersion(),
                    info.getSymAlgAbility(),
                    info.getHashAlgAbility(),
                    info.getBufferSize(),
                    libraryDigestPrefix());
        } catch (org.liuzx.jce.provider.exception.SDFException e) {
            throw new SdfException(SdfErrorMapper.map(e.getErrorCode()), "deviceInfo", e.getErrorCode(), e);
        } catch (SdfException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new SdfException(SdfErrorCategory.NATIVE_DEPENDENCY_UNAVAILABLE, "deviceInfo", 0, e);
        }
    }

    // DEVICEINFO reports algorithm families, not a concrete signing operation ID.
    static Set<AlgorithmFamily> decodeFamilies(int asymmetric, int hash) {
        Set<AlgorithmFamily> result = new LinkedHashSet<AlgorithmFamily>();
        if ((asymmetric & 0x00020000) != 0) { result.add(AlgorithmFamily.SM2); }
        if ((asymmetric & 0x00010000) != 0) { result.add(AlgorithmFamily.RSA); }
        if ((hash & 1) != 0) { result.add(AlgorithmFamily.SM3); }
        return result;
    }

    @Override
    public SdfCapabilities capabilities() {
        ensureOpen();
        Set<AlgorithmFamily> families = new LinkedHashSet<AlgorithmFamily>();
        try (SDFSession session = sessionManager.borrowSession()) {
            org.liuzx.jce.jna.structure.DEVICEINFO.ByReference info = new org.liuzx.jce.jna.structure.DEVICEINFO.ByReference();
            int result = sessionManager.getSdfLibrary().SDF_GetDeviceInfo(session.getSessionHandle(), info);
            session.checkResult(result);
            if (result != 0) { throw new SdfException(SdfErrorMapper.map(result), "capabilities", result, null); }
            families.addAll(decodeFamilies(info.AsymAlgAbility[0], info.HashAlgAbility));
        }
        SDFSessionManager manager = sessionManager != null
                ? sessionManager
                : SDFSessionManager.getInstance();
        return new SdfCapabilities(
                families,
                families.contains(AlgorithmFamily.SM2),
                SM2SignatureSpi.DEFAULT_USER_ID_STRING,
                manager.getPoolSize(),
                manager.getAvailableSessionCount(),
                manager.getBorrowTimeoutMillis());
    }

    @Override
    public byte[] exportSignPublicKey(int keyIndex) {
        ensureOpen();
        Exception sm2Failure = null;
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("SM2", PROVIDER_NAME);
            generator.initialize(new SM2InternalKeyGenParameterSpec(
                    keyIndex, SM2InternalKeyGenParameterSpec.KeyType.SIGN));
            KeyPair pair = generator.generateKeyPair();
            byte[] encoded = pair.getPublic().getEncoded();
            if (encoded != null && encoded.length > 0) {
                return encoded;
            }
            sm2Failure = new IllegalStateException("SM2 public key encoding was empty");
        } catch (Exception e) {
            sm2Failure = e;
        }

        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", PROVIDER_NAME);
            generator.initialize(new RSAInternalKeyGenParameterSpec(keyIndex));
            KeyPair pair = generator.generateKeyPair();
            byte[] encoded = pair.getPublic().getEncoded();
            if (encoded != null && encoded.length > 0) {
                return encoded;
            }
            throw new SdfException(SdfErrorCategory.OPERATION_FAILED, "exportSignPublicKey", 0, sm2Failure);
        } catch (SdfException e) {
            throw e;
        } catch (Exception rsaFailure) {
            // Prefer the RSA failure classification when it carries a device error code;
            // otherwise fall back to the SM2 failure captured earlier.
            SdfException mapped = mapFailure("exportSignPublicKey", rsaFailure);
            if (mapped.category() == SdfErrorCategory.NATIVE_DEPENDENCY_UNAVAILABLE && sm2Failure != null) {
                throw mapFailure("exportSignPublicKey", sm2Failure);
            }
            throw mapped;
        }
    }

    @Override
    public byte[] signSm2(int keyIndex, byte[] message, char[] pinOrNull) {
        ensureOpen();
        if (message == null) {
            throw new SdfException(SdfErrorCategory.OPERATION_FAILED, "signSm2", 0, null);
        }
        try {
            ECCrefPublicKey publicKey = exportSm2SignPublicKey(keyIndex);
            SM2PrivateKey privateKey = new SM2PrivateKey(keyIndex, pinOrNull, publicKey);
            Signature signature = Signature.getInstance("SM3withSM2", PROVIDER_NAME);
            signature.initSign(privateKey);
            signature.update(message);
            byte[] der = signature.sign();
            return toRawSignature(ASN1Util.fromASN1Signature(der));
        } catch (SdfException e) {
            throw e;
        } catch (Exception e) {
            throw mapFailure("signSm2", e);
        }
    }

    @Override
    public byte[] signSm2Digest(int keyIndex, byte[] digest, char[] pinOrNull) {
        ensureOpen();
        validateDigestLength(digest);
        try (SDFSession session = sessionManager.borrowSession()) {
            final ECCSignature.ByReference out = new ECCSignature.ByReference();
            final byte[] e = digest;
            final int index = keyIndex;
            int rv = withPrivateKeyAccess(session, index, pinOrNull, new PrivateKeyAction() {
                @Override
                public int run() {
                    return sessionManager.getSdfLibrary().SDF_InternalSign_ECC(
                            session.getSessionHandle(), index, e, e.length, out);
                }
            });
            if (rv != 0) {
                throw new SdfException(SdfErrorMapper.map(rv), "signSm2Digest", rv, null);
            }
            return toRawSignature(out);
        } catch (SdfException e) {
            throw e;
        } catch (Exception e) {
            throw mapFailure("signSm2Digest", e);
        }
    }

    @Override
    public byte[] signRsa(int keyIndex, byte[] message, char[] pinOrNull) {
        ensureOpen();
        if (message == null) {
            throw new SdfException(SdfErrorCategory.OPERATION_FAILED, "signRsa", 0, null);
        }
        try {
            RSAPublicKey publicKey = exportRsaSignPublicKey(keyIndex);
            SDFRSAPrivateKey privateKey = new SDFRSAPrivateKey(keyIndex, pinOrNull, publicKey);
            Signature signature = Signature.getInstance("SHA256withRSA", PROVIDER_NAME);
            signature.initSign(privateKey);
            signature.update(message);
            byte[] result = signature.sign();
            int expectedLength = publicKey.getModulus().bitLength() / 8;
            if (result.length != expectedLength) {
                throw new SdfException(SdfErrorCategory.OPERATION_FAILED, "signRsa", 0, null);
            }
            return result;
        } catch (SdfException e) {
            throw e;
        } catch (Exception e) {
            throw mapFailure("signRsa", e);
        }
    }

    @Override
    public byte[] exportSignPublicKey(int keyIndex, String algorithm) {
        ensureOpen();
        try {
            if ("RSA".equals(algorithm)) { return exportRsaSignPublicKey(keyIndex).getEncoded(); }
            if ("SM2".equals(algorithm)) {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("SM2", PROVIDER_NAME);
                generator.initialize(new SM2InternalKeyGenParameterSpec(keyIndex, SM2InternalKeyGenParameterSpec.KeyType.SIGN));
                return generator.generateKeyPair().getPublic().getEncoded();
            }
            throw new SdfException(SdfErrorCategory.ALGORITHM_UNSUPPORTED, "exportSignPublicKey", 0, null);
        } catch (SdfException failure) { throw failure; }
        catch (Exception failure) { throw mapFailure("exportSignPublicKey", failure); }
    }

    @Override
    public boolean rsaDigestSigningSupported() { return capabilities().families().contains(AlgorithmFamily.RSA); }

    @Override
    public byte[] signRsaDigest(int keyIndex, byte[] digest, char[] pinOrNull) {
        ensureOpen();
        validateDigestLength(digest, "signRsaDigest");
        try {
            RSAPublicKey publicKey = exportRsaSignPublicKey(keyIndex);
            int length = (publicKey.getModulus().bitLength() + 7) / 8;
            byte[] encoded = rsaDigestBlock(digest, length);
            try (SDFSession session = sessionManager.borrowSession()) {
                byte[] output = new byte[length];
                com.sun.jna.ptr.IntByReference size = new com.sun.jna.ptr.IntByReference(length);
                int result = withPrivateKeyAccess(session, keyIndex, pinOrNull, () -> {
                    int code = sessionManager.getSdfLibrary().SDF_InternalPrivateKeyOperation_RSA(
                        session.getSessionHandle(), keyIndex, encoded, encoded.length, output, size);
                    session.checkResult(code);
                    return code;
                });
                if (result != 0 || size.getValue() != length) {
                    throw new SdfException(SdfErrorMapper.map(result), "signRsaDigest", result, null);
                }
                return output;
            }
        } catch (SdfException failure) { throw failure; }
        catch (Exception failure) { throw mapFailure("signRsaDigest", failure); }
    }

    static byte[] rsaDigestBlock(byte[] digest, int length) {
        validateDigestLength(digest, "signRsaDigest");
        byte[] prefix = new byte[] {0x30,0x31,0x30,0x0d,0x06,0x09,0x60,(byte)0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20};
        if (length < prefix.length + digest.length + 11) { throw new IllegalArgumentException("RSA modulus is too short"); }
        byte[] block = new byte[length]; block[1] = 1;
        int separator = length - prefix.length - digest.length - 1;
        java.util.Arrays.fill(block, 2, separator, (byte)0xff);
        System.arraycopy(prefix, 0, block, separator + 1, prefix.length);
        System.arraycopy(digest, 0, block, length - digest.length, digest.length);
        return block;
    }

    /**
     * 校验摘要签名入参：长度必须为 32，否则抛 {@code OPERATION_FAILED}。
     * 包私有静态方法，便于在无硬件环境下测试。
     */
    static void validateDigestLength(byte[] digest) {
        validateDigestLength(digest, "signSm2Digest");
    }

    private static void validateDigestLength(byte[] digest, String operation) {
        if (digest == null || digest.length != 32) {
            throw new SdfException(SdfErrorCategory.OPERATION_FAILED, operation, 0, null);
        }
    }

    /**
     * 把 64 字节右对齐的 {@code r}/{@code s} 结构压成 SM2 规范的 64 字节 {@code r[32] ‖ s[32]}。
     */
    private static byte[] toRawSignature(ECCSignature signature) {
        byte[] raw = new byte[64];
        System.arraycopy(signature.r, signature.r.length - 32, raw, 0, 32);
        System.arraycopy(signature.s, signature.s.length - 32, raw, 32, 32);
        return raw;
    }

    private ECCrefPublicKey exportSm2SignPublicKey(int keyIndex) {
        try (SDFSession session = sessionManager.borrowSession()) {
            ECCrefPublicKey.ByReference reference = new ECCrefPublicKey.ByReference();
            int rv = sessionManager.getSdfLibrary().SDF_ExportSignPublicKey_ECC(
                    session.getSessionHandle(), keyIndex, reference);
            if (rv != 0) {
                throw new SdfException(SdfErrorMapper.map(rv), "exportSignPublicKey", rv, null);
            }
            return reference;
        }
    }

    private RSAPublicKey exportRsaSignPublicKey(int keyIndex) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", PROVIDER_NAME);
        generator.initialize(new RSAInternalKeyGenParameterSpec(keyIndex));
        KeyPair pair = generator.generateKeyPair();
        return (RSAPublicKey) pair.getPublic();
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            // The session pool is process-wide and owned by SDFSessionManager; the facade only
            // stops accepting new calls. It does not tear down the shared pool.
            onClosed();
        }
    }

    /** 关闭时的钩子，供子类/测试观察；默认无操作。 */
    void onClosed() {
        // no-op
    }

    private void ensureOpen() {
        if (closed.get()) {
            throw new IllegalStateException("SdfDevice is closed");
        }
    }

    /**
     * 私钥访问权生命周期：按需申请，{@code finally} 中释放。PIN 只作为局部变量存在，
     * 不会写入任何字段或缓存。
     */
    int withPrivateKeyAccess(SDFSession session, int keyIndex, char[] pinOrNull,
                             PrivateKeyAction action) throws Exception {
        boolean hasPin = pinOrNull != null && pinOrNull.length > 0;
        if (hasPin) {
            int accessRight = sessionManager.getPrivateKeyAccessRight(session, keyIndex, pinOrNull);
            if (accessRight != 0) {
                throw new SdfException(SdfErrorMapper.map(accessRight),
                        "SDF_GetPrivateKeyAccessRight", accessRight, null);
            }
        }
        try {
            return action.run();
        } finally {
            if (hasPin) {
                SDFLibrary library = sessionManager.getSdfLibrary();
                library.SDF_ReleasePrivateKeyAccessRight(session.getSessionHandle(), keyIndex);
            }
        }
    }

    /** 包私有动作接口，避免在公开签名中出现任何内部类型。 */
    interface PrivateKeyAction {
        int run() throws Exception;
    }

    private static SdfException mapFailure(String operation, Throwable failure) {
        Throwable current = failure;
        while (current != null) {
            if (current instanceof org.liuzx.jce.provider.exception.SDFException) {
                int code = ((org.liuzx.jce.provider.exception.SDFException) current).getErrorCode();
                return new SdfException(SdfErrorMapper.map(code), operation, code, failure);
            }
            if (current instanceof UnsatisfiedLinkError || current instanceof NoClassDefFoundError) {
                return new SdfException(SdfErrorCategory.NATIVE_DEPENDENCY_UNAVAILABLE, operation, 0, failure);
            }
            current = current.getCause();
        }
        return new SdfException(SdfErrorCategory.OPERATION_FAILED, operation, 0, failure);
    }

    private static String modelClassOf(String deviceName) {
        if (deviceName == null || deviceName.trim().isEmpty()) {
            return "unknown";
        }
        return deviceName.trim();
    }

    private static String libraryDigestPrefix() {
        // No public accessor exposes the loaded library digest yet; keep a stable placeholder
        // so the value never contains a path or file name.
        return "unknown";
    }
}
