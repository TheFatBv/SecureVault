package securevault.server.security;

/**
 * Excepción lanzada cuando un token es inválido, está malformado, expirado o alterado.
 */
public class TokenException extends Exception {

    public TokenException(String message) {
        super(message);
    }

    public TokenException(String message, Throwable cause) {
        super(message, cause);
    }
}
