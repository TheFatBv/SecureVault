package securevault.common.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Stateless utility for computing and constant-time verifying {@code HmacSHA256} signatures.
 */
public final class HmacUtil {

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final int MIN_KEY_BYTES = 32;

    private static final String ERR_INVALID_KEY = "HMAC key must be at least 32 bytes long.";
    private static final String ERR_NULL_DATA = "HMAC input data cannot be null.";
    private static final String ERR_HMAC_COMPUTE = "Failed to compute HmacSHA256 signature.";

    private HmacUtil() {
    }

    public static byte[] sign(byte[] key, byte[] data) throws CryptoException {
        if (key == null || key.length < MIN_KEY_BYTES) {
            throw new IllegalArgumentException(ERR_INVALID_KEY);
        }
        if (data == null) {
            throw new IllegalArgumentException(ERR_NULL_DATA);
        }
        try {
            Mac sha256Hmac = Mac.getInstance(HMAC_ALGORITHM);
            SecretKeySpec secretKey = new SecretKeySpec(key, HMAC_ALGORITHM);
            sha256Hmac.init(secretKey);
            return sha256Hmac.doFinal(data);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_HMAC_COMPUTE, ex);
        }
    }

    /**
     * Computes a standard Base64-encoded {@code HmacSHA256} signature for UTF-8 string data.
     */
    public static String generateHmacBase64(byte[] key, String data) throws CryptoException {
        if (data == null) {
            throw new IllegalArgumentException(ERR_NULL_DATA);
        }
        byte[] hash = sign(key, data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(hash);
    }

    /**
     * Computes an unpadded Base64Url-encoded {@code HmacSHA256} signature for UTF-8 string data.
     */
    public static String generateHmacBase64Url(byte[] key, String data) throws CryptoException {
        if (data == null) {
            throw new IllegalArgumentException(ERR_NULL_DATA);
        }
        byte[] hash = sign(key, data.getBytes(StandardCharsets.UTF_8));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    }

    /**
     * Verifies a raw HMAC signature in constant time using {@link MessageDigest#isEqual}.
     */
    public static boolean verify(byte[] key, byte[] data, byte[] expectedMac) throws CryptoException {
        if (expectedMac == null) {
            return false;
        }
        byte[] computed = sign(key, data);
        return MessageDigest.isEqual(computed, expectedMac);
    }

    /**
     * Verifies a Base64-encoded HMAC signature for UTF-8 string data in constant time.
     */
    public static boolean verifyHmacBase64(byte[] key, String data, String expectedBase64Mac) throws CryptoException {
        if (data == null || expectedBase64Mac == null || expectedBase64Mac.trim().isEmpty()) {
            return false;
        }
        byte[] expectedMac;
        try {
            expectedMac = Base64.getDecoder().decode(expectedBase64Mac);
        } catch (IllegalArgumentException ex) {
            return false;
        }
        return verify(key, data.getBytes(StandardCharsets.UTF_8), expectedMac);
    }
}
