package org.liuzx.jce.demo;

import org.liuzx.jce.provider.LiuZXProvider;
import org.liuzx.jce.provider.asymmetric.rsa.RSAInternalKeyGenParameterSpec;
import org.liuzx.jce.provider.asymmetric.rsa.SDFRSAPrivateKey;
import org.liuzx.jce.provider.asymmetric.sm2.SM2InternalKeyGenParameterSpec;
import org.liuzx.jce.provider.asymmetric.sm2.SM2PrivateKey;
import org.liuzx.jce.provider.asymmetric.sm2.SM2PublicKey;
import org.liuzx.jce.provider.exception.SDFException;
import org.liuzx.jce.provider.symmetric.SDFSM4Keys;
import org.liuzx.jce.provider.util.HexUtil;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Locale;

/** Non-interactive examples of calling the LiuZX Provider through JCE. */
public final class JceUsageDemo {

    private static final String PIN_ENV = "LIUZX_DEMO_PIN";
    private static final String SM3_ABC =
            "66C7F0F462EEEDD9D1F2D46BDC10E4E24167C4875CF2F7A2297DA02B8F4BA8E0";
    private static final byte[] MESSAGE = "LiuZX JCE demo".getBytes(StandardCharsets.UTF_8);

    private final Provider provider = new LiuZXProvider();
    private final PrintStream out;

    private enum Command {
        ALL, RSA_EXTERNAL, SM2_EXTERNAL, SM3, SM4_ECB, SM4_CBC, SM4_CFB, SM4_OFB,
        RANDOM, HMAC_SM3, SM4_MAC, ECDSA, EDDSA,
        RSA_SIGN_INTERNAL, SM2_SIGN_INTERNAL, SM4_CBC_INTERNAL;

        boolean usesKeyIndex() {
            return this == RSA_SIGN_INTERNAL || this == SM2_SIGN_INTERNAL || this == SM4_CBC_INTERNAL;
        }
    }

    private JceUsageDemo(PrintStream out) {
        this.out = out;
    }

    public static void main(String[] args) {
        int status = run(args, System.out, System.err);
        if (status != 0) {
            System.exit(status);
        }
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length == 0 || (args.length == 1 && "--help".equals(args[0]))) {
            printUsage(out);
            return 0;
        }

        Command command;
        int keyIndex = 0;
        try {
            command = Command.valueOf(args[0].toUpperCase(Locale.ROOT).replace('-', '_'));
        } catch (IllegalArgumentException e) {
            err.println("Unknown demo command. Use demo --help.");
            return 2;
        }
        if (args.length != (command.usesKeyIndex() ? 2 : 1)) {
            err.println("Wrong number of demo arguments. Use demo --help.");
            return 2;
        }
        if (command.usesKeyIndex()) {
            try {
                keyIndex = Integer.parseInt(args[1]);
            } catch (NumberFormatException ignored) {
                // The check below also rejects zero and negative indexes.
            }
            if (keyIndex <= 0) {
                err.println("Key index must be a positive integer.");
                return 2;
            }
        }

        try {
            new JceUsageDemo(out).execute(command, keyIndex);
            return 0;
        } catch (GeneralSecurityException | RuntimeException | LinkageError e) {
            Throwable cause = e;
            while (!(cause instanceof SDFException) && cause.getCause() != null && cause.getCause() != cause) {
                cause = cause.getCause();
            }
            String detail = cause.getMessage();
            if (cause instanceof SDFException) {
                int errorCode = ((SDFException) cause).getErrorCode();
                detail = String.format("SDF 0x%08X (%s)", errorCode, SDFException.getErrorDescription(errorCode));
            }
            err.println("[FAIL] " + args[0] + " - " + (detail == null ? cause.getClass().getSimpleName() : detail));
            return 1;
        }
    }

    private static void printUsage(PrintStream out) {
        out.println("Usage: ./run.sh demo <command> [key-index]");
        out.println("       run.bat demo <command> [key-index]");
        out.println("Core: all, rsa-external, sm2-external, sm3, sm4-ecb, sm4-cbc");
        out.println("Internal: rsa-sign-internal <key-index>, sm2-sign-internal <key-index>,");
        out.println("          sm4-cbc-internal <key-index>");
        out.println("Optional: random, hmac-sm3, sm4-mac, sm4-cfb, sm4-ofb, ecdsa, eddsa");
        out.println("Set " + PIN_ENV + " in the environment if the internal signing key requires a PIN.");
    }

    private void execute(Command command, int keyIndex) throws GeneralSecurityException {
        switch (command) {
            case ALL:
                externalRsa();
                externalSm2();
                sm3();
                sm4("ECB", sm4Key());
                sm4("CBC", sm4Key());
                break;
            case RSA_EXTERNAL:
                externalRsa();
                break;
            case SM2_EXTERNAL:
                externalSm2();
                break;
            case RSA_SIGN_INTERNAL:
                signWithInternalKey(keyIndex, true);
                break;
            case SM2_SIGN_INTERNAL:
                signWithInternalKey(keyIndex, false);
                break;
            case SM3:
                sm3();
                break;
            case SM4_ECB:
                sm4("ECB", sm4Key());
                break;
            case SM4_CBC:
                sm4("CBC", sm4Key());
                break;
            case SM4_CFB:
                sm4("CFB", sm4Key());
                break;
            case SM4_OFB:
                sm4("OFB", sm4Key());
                break;
            case SM4_CBC_INTERNAL:
                sm4("CBC", SDFSM4Keys.internalKey(keyIndex));
                break;
            case RANDOM:
                hardwareRandom(32);
                out.println("[PASS] SDF generated 32 random bytes");
                break;
            case HMAC_SM3:
                hmacSm3();
                break;
            case SM4_MAC:
                // Some devices require a full block for SM4 CBC-MAC.
                checkMac("SM4MAC", sm4Key(), "0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
                break;
            case ECDSA:
                signAndVerify("ECDSA external", "SHA256withECDSA", externalKeyPair("ECDSA", 256));
                break;
            case EDDSA:
                signAndVerify("EdDSA external", "EdDSA", externalKeyPair("EdDSA", 256));
                break;
        }
    }

    private void externalRsa() throws GeneralSecurityException {
        KeyPair pair = externalKeyPair("RSA", 2048);
        signAndVerify("RSA external", "SHA256withRSA", pair);
        roundTrip("RSA/ECB/PKCS1Padding", pair.getPublic(), pair.getPrivate(), null);
    }

    private void externalSm2() throws GeneralSecurityException {
        KeyPair signingPair = externalKeyPair("SM2", 256);
        signAndVerify("SM2 external", "SM3withSM2", signingPair);

        KeyPair encryptionPair = externalKeyPair("SM2", 256);
        roundTrip("SM2", encryptionPair.getPublic(), encryptionPair.getPrivate(), null);
    }

    private KeyPair externalKeyPair(String algorithm, int bits) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm, provider);
        generator.initialize(bits);
        return generator.generateKeyPair();
    }

    private void signWithInternalKey(int keyIndex, boolean rsa) throws GeneralSecurityException {
        String configuredPin = System.getenv(PIN_ENV);
        char[] pin = configuredPin == null || configuredPin.isEmpty() ? null : configuredPin.toCharArray();
        try {
            if (rsa) {
                signWithInternalRsa(keyIndex, pin);
            } else {
                signWithInternalSm2(keyIndex, pin);
            }
        } finally {
            if (pin != null) {
                Arrays.fill(pin, '\0');
            }
        }
    }

    private void signWithInternalRsa(int keyIndex, char[] pin) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", provider);
        generator.initialize(new RSAInternalKeyGenParameterSpec(keyIndex));
        RSAPublicKey publicKey = (RSAPublicKey) generator.generateKeyPair().getPublic();
        KeyPair reference = new KeyPair(publicKey, new SDFRSAPrivateKey(keyIndex, pin, publicKey));
        signAndVerify("RSA internal", "SHA256withRSA", reference);
    }

    private void signWithInternalSm2(int keyIndex, char[] pin) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("SM2", provider);
        generator.initialize(new SM2InternalKeyGenParameterSpec(keyIndex, SM2InternalKeyGenParameterSpec.KeyType.SIGN));
        SM2PublicKey publicKey = (SM2PublicKey) generator.generateKeyPair().getPublic();
        KeyPair reference = new KeyPair(publicKey, new SM2PrivateKey(keyIndex, pin, publicKey.getEccPublicKey()));
        signAndVerify("SM2 internal", "SM3withSM2", reference);
    }

    private void signAndVerify(String label, String algorithm, KeyPair pair) throws GeneralSecurityException {
        Signature signer = Signature.getInstance(algorithm, provider);
        signer.initSign(pair.getPrivate());
        signer.update(MESSAGE);
        byte[] signature = signer.sign();

        Signature verifier = Signature.getInstance(algorithm, provider);
        verifier.initVerify(pair.getPublic());
        verifier.update(MESSAGE);
        if (!verifier.verify(signature)) {
            throw new GeneralSecurityException(algorithm + " signature verification failed");
        }
        out.println("[PASS] " + label + " " + algorithm + " sign / verify");
    }

    private void sm3() throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SM3", provider);
        digest.update((byte) 'a');
        byte[] result = digest.digest(new byte[] {'b', 'c'});
        String hex = HexUtil.toHexString(result);
        if (!SM3_ABC.equals(hex)) {
            throw new GeneralSecurityException("SM3 digest differs from the abc test vector");
        }
        out.println("[PASS] SM3(abc) = " + hex);
    }

    private SecretKey sm4Key() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("SM4", provider);
        generator.init(128);
        return generator.generateKey();
    }

    private void sm4(String mode, SecretKey key) throws GeneralSecurityException {
        IvParameterSpec iv = "ECB".equals(mode) ? null : new IvParameterSpec(hardwareRandom(16));
        roundTrip("SM4/" + mode + "/PKCS5Padding", key, key, iv);
    }

    private void roundTrip(String transformation, Key encryptionKey, Key decryptionKey,
                           IvParameterSpec iv) throws GeneralSecurityException {
        Cipher encryptor = Cipher.getInstance(transformation, provider);
        encryptor.init(Cipher.ENCRYPT_MODE, encryptionKey, iv);
        byte[] ciphertext = encryptor.doFinal(MESSAGE);

        Cipher decryptor = Cipher.getInstance(transformation, provider);
        decryptor.init(Cipher.DECRYPT_MODE, decryptionKey, iv);
        byte[] recovered = decryptor.doFinal(ciphertext);
        if (!Arrays.equals(MESSAGE, recovered)) {
            throw new GeneralSecurityException(transformation + " decrypted bytes differ from the original");
        }
        out.println("[PASS] " + transformation + " encrypt / decrypt");
    }

    private byte[] hardwareRandom(int length) throws GeneralSecurityException {
        byte[] bytes = new byte[length];
        SecureRandom.getInstance("SDF", provider).nextBytes(bytes);
        return bytes;
    }

    private void hmacSm3() throws GeneralSecurityException {
        byte[] keyBytes = hardwareRandom(16);
        try {
            checkMac("HmacSM3", new SecretKeySpec(keyBytes, "HmacSM3"), MESSAGE);
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    private void checkMac(String algorithm, SecretKey key, byte[] message) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(algorithm, provider);
        mac.init(key);
        byte[] expected = mac.doFinal(message);

        Mac verifier = Mac.getInstance(algorithm, provider);
        verifier.init(key);
        verifier.update(message, 0, 1);
        verifier.update(message, 1, message.length - 1);
        if (expected.length != mac.getMacLength() || !MessageDigest.isEqual(expected, verifier.doFinal())) {
            throw new GeneralSecurityException(algorithm + " verification failed");
        }
        out.println("[PASS] " + algorithm + " compute / verify");
    }
}
