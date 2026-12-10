package securevault.common.crypto;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Utilidad sin estado para cifrado autenticado {@code AES-256-GCM} (transporte y reposo).
 * Usa IV aleatorio de 12 bytes y tag de autenticación de 128 bits.
 */
public final class AesGcmUtil {

    public static final int AES_KEY_BITS = 256;
    public static final int AES_KEY_BYTES = 32;
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;

    private static final String AES_ALGORITHM = "AES";
    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int MIN_AAD_BYTES = 1;
    private static final byte WIPE_BYTE = 0;

    private static final String ERR_INVALID_KEY_LEN = "La clave AES-256 debe tener exactamente 32 bytes.";
    private static final String ERR_INVALID_IV_LEN = "El IV de AES-GCM debe tener exactamente 12 bytes.";
    private static final String ERR_NULL_INPUT = "Los datos de entrada no pueden ser nulos.";
    private static final String ERR_KEY_GEN = "Error al generar clave efímera AES-256.";
    private static final String ERR_ENCRYPT = "Error al cifrar con AES-256-GCM.";
    private static final String ERR_DECRYPT = "Error al descifrar o verificar tag AES-256-GCM.";

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private AesGcmUtil() {
    }

    public static byte[] generateRandomKey() throws CryptoException {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance(AES_ALGORITHM);
            keyGen.init(AES_KEY_BITS, SECURE_RANDOM);
            SecretKey key = keyGen.generateKey();
            byte[] encoded = key.getEncoded();
            return Arrays.copyOf(encoded, encoded.length);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_KEY_GEN, ex);
        }
    }

    public static byte[] generateRandomIv() {
        byte[] iv = new byte[GCM_IV_BYTES];
        SECURE_RANDOM.nextBytes(iv);
        return iv;
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] plaintext) throws CryptoException {
        return encrypt(key, iv, plaintext, null);
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] plaintext, byte[] aad) throws CryptoException {
        validateKeyAndIv(key, iv);
        if (plaintext == null) {
            throw new IllegalArgumentException(ERR_NULL_INPUT);
        }
        try {
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            SecretKeySpec keySpec = new SecretKeySpec(key, AES_ALGORITHM);
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_BITS, iv);
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);
            if (aad != null && aad.length >= MIN_AAD_BYTES) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_ENCRYPT, ex);
        }
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] ciphertext) throws CryptoException {
        return decrypt(key, iv, ciphertext, null);
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] ciphertext, byte[] aad) throws CryptoException {
        validateKeyAndIv(key, iv);
        if (ciphertext == null) {
            throw new IllegalArgumentException(ERR_NULL_INPUT);
        }
        try {
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            SecretKeySpec keySpec = new SecretKeySpec(key, AES_ALGORITHM);
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);
            if (aad != null && aad.length >= MIN_AAD_BYTES) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_DECRYPT, ex);
        }
    }

    public static void wipe(byte[] sensitive) {
        if (sensitive != null) {
            Arrays.fill(sensitive, WIPE_BYTE);
        }
    }

    private static void validateKeyAndIv(byte[] key, byte[] iv) {
        if (key == null || key.length != AES_KEY_BYTES) {
            throw new IllegalArgumentException(ERR_INVALID_KEY_LEN);
        }
        if (iv == null || iv.length != GCM_IV_BYTES) {
            throw new IllegalArgumentException(ERR_INVALID_IV_LEN);
        }
    }
}
