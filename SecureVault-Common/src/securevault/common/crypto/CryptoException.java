package securevault.common.crypto;

/**
 * Excepción unificada para errores de cifrado, descifrado, firma o verificación.
 */
public class CryptoException extends Exception {

    public CryptoException(String message) {
        super(message);
    }

    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}
