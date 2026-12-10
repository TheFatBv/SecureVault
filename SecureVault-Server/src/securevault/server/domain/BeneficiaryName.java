package securevault.server.domain;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Primitiva de Dominio inmutable para nombres de beneficiarios permitidos.
 */
public final class BeneficiaryName {

    private static final String REGEX = "^[\\p{L}0-9 .,'&-]{3,120}$";
    private static final Pattern PATTERN = Pattern.compile(REGEX);
    private static final String ERR_INVALID = "Nombre de beneficiario inválido (3-120 caracteres permitidos).";

    private final String value;

    private BeneficiaryName(String value) {
        if (value == null || !PATTERN.matcher(value).matches()) {
            throw new DomainValidationException(ERR_INVALID);
        }
        this.value = value;
    }

    public static BeneficiaryName of(String raw) {
        return new BeneficiaryName(raw == null ? null : raw.trim());
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof BeneficiaryName) && value.equals(((BeneficiaryName) o).value);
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
