package securevault.common.crypto;

/**
 * Unified exception for encryption, decryption, signing, and verification errors.
 */
public class CryptoException extends Exception {

    public CryptoException(String message) {
        super(message);
    }

    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}
