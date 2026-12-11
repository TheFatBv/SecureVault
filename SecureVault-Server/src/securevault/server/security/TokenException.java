package securevault.server.security;

/**
 * Exception thrown when a token is invalid, malformed, expired, or tampered with.
 */
public class TokenException extends Exception {

    public TokenException(String message) {
        super(message);
    }

    public TokenException(String message, Throwable cause) {
        super(message, cause);
    }
}
