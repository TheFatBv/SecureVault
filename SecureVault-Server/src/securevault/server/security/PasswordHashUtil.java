package securevault.server.security;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import securevault.common.crypto.CryptoException;
import securevault.common.security.ReadOnceChars;

/**
 * Stateless password hashing and constant-time verification using {@code PBKDF2WithHmacSHA256}.
 */
public final class PasswordHashUtil {

    public static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";
    public static final int ITERATIONS = 120_000;
    public static final int KEY_LENGTH_BITS = 256;
    public static final int SALT_BYTES = 32;

    private static final char WIPE_CHAR = '\0';
    private static final byte WIPE_BYTE = 0;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private PasswordHashUtil() {
    }

    public static String generateSaltBase64() {
        byte[] salt = new byte[SALT_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    public static String hashPasswordBase64(char[] passwordChars, String saltBase64) throws CryptoException {
        if (passwordChars == null || passwordChars.length == 0 || saltBase64 == null) {
            throw new IllegalArgumentException("Password and salt cannot be empty.");
        }
        byte[] salt = Base64.getDecoder().decode(saltBase64);
        byte[] derived = derive(passwordChars, salt);
        try {
            return Base64.getEncoder().encodeToString(derived);
        } finally {
            Arrays.fill(derived, WIPE_BYTE);
        }
    }

    public static boolean verifyPassword(
            ReadOnceChars passwordContainer,
            String expectedHashBase64,
            String saltBase64) throws CryptoException {
        if (passwordContainer == null || expectedHashBase64 == null || saltBase64 == null) {
            return false;
        }
        char[] passwordChars = passwordContainer.consume();
        byte[] salt;
        byte[] expectedBytes;
        try {
            salt = Base64.getDecoder().decode(saltBase64);
            expectedBytes = Base64.getDecoder().decode(expectedHashBase64);
        } catch (IllegalArgumentException ex) {
            Arrays.fill(passwordChars, WIPE_CHAR);
            return false;
        }

        byte[] actualBytes = null;
        try {
            actualBytes = derive(passwordChars, salt);
            return MessageDigest.isEqual(expectedBytes, actualBytes);
        } finally {
            Arrays.fill(passwordChars, WIPE_CHAR);
            if (actualBytes != null) {
                Arrays.fill(actualBytes, WIPE_BYTE);
            }
        }
    }

    private static byte[] derive(char[] passwordChars, byte[] salt) throws CryptoException {
        PBEKeySpec spec = new PBEKeySpec(passwordChars, salt, ITERATIONS, KEY_LENGTH_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            return skf.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("Failed to derive PBKDF2WithHmacSHA256 hash.", ex);
        } finally {
            spec.clearPassword();
        }
    }
}
