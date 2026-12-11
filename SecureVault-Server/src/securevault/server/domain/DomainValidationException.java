package securevault.server.domain;

/**
 * Exception thrown when an input violates a Domain Primitive invariant.
 */
public class DomainValidationException extends IllegalArgumentException {

    public DomainValidationException(String message) {
        super(message);
    }
}
