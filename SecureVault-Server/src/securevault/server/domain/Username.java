package securevault.server.domain;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Primitiva de Dominio inmutable para nombres de usuario válidos.
 */
public final class Username {

    private static final String REGEX = "^[a-zA-Z0-9._-]{3,50}$";
    private static final Pattern PATTERN = Pattern.compile(REGEX);
    private static final String ERR_INVALID = "Username inválido (3-50 caracteres alfanuméricos, '.', '_' o '-').";

    private final String value;

    private Username(String value) {
        if (value == null || !PATTERN.matcher(value).matches()) {
            throw new DomainValidationException(ERR_INVALID);
        }
        this.value = value;
    }

    public static Username of(String raw) {
        return new Username(raw == null ? null : raw.trim());
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof Username) && value.equals(((Username) o).value);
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
