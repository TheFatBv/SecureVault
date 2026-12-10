package securevault.server.domain;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Primitiva de Dominio inmutable para folios de órdenes financieras.
 */
public final class OrderFolio {

    private static final String REGEX = "^[A-Z0-9-]{6,36}$";
    private static final Pattern PATTERN = Pattern.compile(REGEX);
    private static final String ERR_INVALID = "Folio inválido (6-36 caracteres A-Z, 0-9 o '-').";

    private final String value;

    private OrderFolio(String value) {
        if (value == null || !PATTERN.matcher(value).matches()) {
            throw new DomainValidationException(ERR_INVALID);
        }
        this.value = value;
    }

    public static OrderFolio of(String raw) {
        return new OrderFolio(raw == null ? null : raw.trim().toUpperCase(Locale.ROOT));
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof OrderFolio) && value.equals(((OrderFolio) o).value);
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
