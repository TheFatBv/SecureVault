package securevault.server.domain;

/**
 * Excepción lanzada cuando una entrada viola invariantes de una Primitiva de Dominio.
 */
public class DomainValidationException extends IllegalArgumentException {

    public DomainValidationException(String message) {
        super(message);
    }
}
