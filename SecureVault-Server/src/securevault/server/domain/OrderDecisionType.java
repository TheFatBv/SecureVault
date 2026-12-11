package securevault.server.domain;

import java.util.Locale;
import java.util.Objects;
import securevault.common.net.OrderProtocol;

/**
 * Immutable Domain Primitive for allowed order authorization decisions.
 */
public final class OrderDecisionType {

    private static final String ERR_INVALID =
            "Invalid decision: only APPROVED or REJECTED are permitted.";

    private final String decisionCode;
    private final String targetOrderStatusCode;

    private OrderDecisionType(String decisionCode, String targetOrderStatusCode) {
        this.decisionCode = decisionCode;
        this.targetOrderStatusCode = targetOrderStatusCode;
    }

    public static OrderDecisionType of(String raw) {
        if (raw == null) {
            throw new DomainValidationException(ERR_INVALID);
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT);
        if (OrderProtocol.DECISION_APPROVED.equals(normalized)) {
            return new OrderDecisionType(OrderProtocol.DECISION_APPROVED, OrderProtocol.STATUS_AUTHORIZED);
        }
        if (OrderProtocol.DECISION_REJECTED.equals(normalized)) {
            return new OrderDecisionType(OrderProtocol.DECISION_REJECTED, OrderProtocol.STATUS_REJECTED);
        }
        throw new DomainValidationException(ERR_INVALID);
    }

    public String value() {
        return decisionCode;
    }

    public String targetOrderStatusCode() {
        return targetOrderStatusCode;
    }

    public boolean isApproved() {
        return OrderProtocol.DECISION_APPROVED.equals(decisionCode);
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof OrderDecisionType)
                && decisionCode.equals(((OrderDecisionType) o).decisionCode);
    }

    @Override
    public int hashCode() {
        return Objects.hash(decisionCode);
    }

    @Override
    public String toString() {
        return decisionCode;
    }
}
