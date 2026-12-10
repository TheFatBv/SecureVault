package securevault.server.domain;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Primitiva de Dominio inmutable para descripciones de órdenes financieras.
 */
public final class OrderDescription {

    private static final int MIN_LEN = 5;
    private static final int MAX_LEN = 500;
    private static final String CONTROL_CHARS_REGEX = "[\\x00-\\x1F\\x7F]";
    private static final Pattern CONTROL_CHARS = Pattern.compile(CONTROL_CHARS_REGEX);
    private static final String FORBIDDEN_LT = "<";
    private static final String FORBIDDEN_GT = ">";
    private static final String ERR_INVALID =
            "Descripción inválida (5-500 caracteres, sin caracteres de control ni '<'/'>').";

    private final String value;

    private OrderDescription(String value) {
        if (value == null
                || value.length() < MIN_LEN
                || value.length() > MAX_LEN
                || CONTROL_CHARS.matcher(value).find()
                || value.contains(FORBIDDEN_LT)
                || value.contains(FORBIDDEN_GT)) {
            throw new DomainValidationException(ERR_INVALID);
        }
        this.value = value;
    }

    public static OrderDescription of(String raw) {
        return new OrderDescription(raw == null ? null : raw.trim());
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof OrderDescription) && value.equals(((OrderDescription) o).value);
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
