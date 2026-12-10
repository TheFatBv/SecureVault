package securevault.server.domain;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Primitiva de Dominio inmutable para identificadores de token (jti en formato UUID).
 */
public final class TokenId {

    private static final String UUID_REGEX = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";
    private static final Pattern UUID_PATTERN = Pattern.compile(UUID_REGEX);
    private static final String ERR_INVALID = "Token ID (jti) debe ser un UUID válido.";

    private final String value;

    private TokenId(String value) {
        if (value == null || !UUID_PATTERN.matcher(value).matches()) {
            throw new DomainValidationException(ERR_INVALID);
        }
        this.value = value;
    }

    public static TokenId of(String raw) {
        return new TokenId(raw == null ? null : raw.trim().toLowerCase(Locale.ROOT));
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof TokenId) && value.equals(((TokenId) o).value);
    }

    @Override
    public int hashCode() {
        return Objects.hash(value);
    }

    @Override
    public String toString() {
        return value;
    }
}
