package securevault.server.domain;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Objects;

/**
 * Immutable Domain Primitive for bounded positive financial amounts.
 */
public final class OrderAmount {

    private static final String MIN_AMOUNT_STR = "0.01";
    private static final String MAX_AMOUNT_STR = "10000000.00";
    private static final BigDecimal MIN_AMOUNT = new BigDecimal(MIN_AMOUNT_STR);
    private static final BigDecimal MAX_AMOUNT = new BigDecimal(MAX_AMOUNT_STR);
    private static final int MAX_SCALE = 2;
    private static final int COMPARE_ZERO = 0;

    private static final String ERR_INVALID_RANGE =
            "Invalid amount: must be between 0.01 and 10000000.00 with at most 2 decimal places.";
    private static final String ERR_REQUIRED = "Order amount is required.";
    private static final String ERR_INVALID_FORMAT = "Invalid numeric amount format.";

    private final BigDecimal value;

    private OrderAmount(BigDecimal value) {
        if (value == null
                || value.scale() > MAX_SCALE
                || value.compareTo(MIN_AMOUNT) < COMPARE_ZERO
                || value.compareTo(MAX_AMOUNT) > COMPARE_ZERO) {
            throw new DomainValidationException(ERR_INVALID_RANGE);
        }
        this.value = value.setScale(MAX_SCALE, RoundingMode.UNNECESSARY);
    }

    public static OrderAmount of(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new DomainValidationException(ERR_REQUIRED);
        }
        try {
            return new OrderAmount(new BigDecimal(raw.trim()));
        } catch (NumberFormatException ex) {
            throw new DomainValidationException(ERR_INVALID_FORMAT);
        }
    }

    public BigDecimal value() {
        return value;
    }

    public String canonicalString() {
        return value.toPlainString();
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof OrderAmount) && value.compareTo(((OrderAmount) o).value) == COMPARE_ZERO;
    }

    @Override
    public int hashCode() {
        return Objects.hash(value.stripTrailingZeros());
    }

    @Override
    public String toString() {
        return value.toPlainString();
    }
}
