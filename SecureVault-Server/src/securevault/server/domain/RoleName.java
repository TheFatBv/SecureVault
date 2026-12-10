package securevault.server.domain;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Primitiva de Dominio inmutable para roles RBAC permitidos.
 */
public final class RoleName {

    public static final String OPERATOR = "OPERATOR";
    public static final String AUTHORIZER = "AUTHORIZER";
    public static final String AUDITOR = "AUDITOR";

    private static final Set<String> ALLOWED = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(OPERATOR, AUTHORIZER, AUDITOR))
    );
    private static final String ERR_INVALID = "Rol no permitido en el sistema.";

    private final String value;

    private RoleName(String value) {
        if (value == null || !ALLOWED.contains(value)) {
            throw new DomainValidationException(ERR_INVALID);
        }
        this.value = value;
    }

    public static RoleName of(String raw) {
        return new RoleName(raw == null ? null : raw.trim().toUpperCase(Locale.ROOT));
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof RoleName) && value.equals(((RoleName) o).value);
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
