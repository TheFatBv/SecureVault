package securevault.common.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Stateless utility for authenticated encryption at rest using {@code AES-256-GCM}.
 * <p>
 * Packed binary layout matches {@code sql/01_schema.sql}:
 * {@code [12-byte random IV || ciphertext || 16-byte GCM tag]}.
 */
public final class AtRestCipherUtil {

    private static final int GCM_TAG_BYTES = AesGcmUtil.GCM_TAG_BITS / 8;
    private static final int MIN_PACKED_BYTES = AesGcmUtil.GCM_IV_BYTES + GCM_TAG_BYTES;
    private static final int OFFSET_ZERO = 0;

    private static final String ERR_NULL_PLAINTEXT = "Plaintext for at-rest encryption cannot be null.";
    private static final String ERR_INVALID_PACKED =
            "Encrypted at-rest blob is null or shorter than IV + GCM tag.";

    private AtRestCipherUtil() {
    }

    public static byte[] encryptField(byte[] masterKey, byte[] plaintext, byte[] aad)
            throws CryptoException {
        if (plaintext == null) {
            throw new IllegalArgumentException(ERR_NULL_PLAINTEXT);
        }
        byte[] iv = AesGcmUtil.generateRandomIv();
        byte[] ciphertextWithTag = AesGcmUtil.encrypt(masterKey, iv, plaintext, aad);
        byte[] packed = new byte[iv.length + ciphertextWithTag.length];
        System.arraycopy(iv, OFFSET_ZERO, packed, OFFSET_ZERO, iv.length);
        System.arraycopy(ciphertextWithTag, OFFSET_ZERO, packed, iv.length, ciphertextWithTag.length);
        return packed;
    }

    public static byte[] decryptField(byte[] masterKey, byte[] packedBlob, byte[] aad)
            throws CryptoException {
        if (packedBlob == null || packedBlob.length < MIN_PACKED_BYTES) {
            throw new CryptoException(ERR_INVALID_PACKED);
        }
        byte[] iv = Arrays.copyOfRange(packedBlob, OFFSET_ZERO, AesGcmUtil.GCM_IV_BYTES);
        byte[] ciphertextWithTag = Arrays.copyOfRange(
                packedBlob, AesGcmUtil.GCM_IV_BYTES, packedBlob.length
        );
        return AesGcmUtil.decrypt(masterKey, iv, ciphertextWithTag, aad);
    }

    public static byte[] encryptUtf8(byte[] masterKey, String plaintext, String aadContext)
            throws CryptoException {
        if (plaintext == null) {
            throw new IllegalArgumentException(ERR_NULL_PLAINTEXT);
        }
        byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] aad = toAadBytes(aadContext);
        try {
            return encryptField(masterKey, plainBytes, aad);
        } finally {
            AesGcmUtil.wipe(plainBytes);
        }
    }

    public static String decryptUtf8(byte[] masterKey, byte[] packedBlob, String aadContext)
            throws CryptoException {
        byte[] aad = toAadBytes(aadContext);
        byte[] plainBytes = decryptField(masterKey, packedBlob, aad);
        try {
            return new String(plainBytes, StandardCharsets.UTF_8);
        } finally {
            AesGcmUtil.wipe(plainBytes);
        }
    }

    private static byte[] toAadBytes(String aadContext) {
        if (aadContext == null || aadContext.isEmpty()) {
            return null;
        }
        return aadContext.getBytes(StandardCharsets.UTF_8);
    }
}
