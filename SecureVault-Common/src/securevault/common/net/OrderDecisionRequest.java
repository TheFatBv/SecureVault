package securevault.common.net;

import java.util.LinkedHashMap;
import java.util.Map;
import securevault.common.util.MiniJson;

/**
 * Immutable DTO for the {@code data} section of an {@code ORDER_DECIDE} payload.
 */
public final class OrderDecisionRequest {

    private static final String EMPTY_COMMENT = "";

    private final long orderId;
    private final String decision;
    private final String comment;
    private final String otpCode;
    private final String authorizerSignature;

    public OrderDecisionRequest(
            long orderId,
            String decision,
            String comment,
            String otpCode,
            String authorizerSignature) {
        this.orderId = orderId;
        this.decision = decision;
        this.comment = comment == null ? EMPTY_COMMENT : comment;
        this.otpCode = otpCode;
        this.authorizerSignature = authorizerSignature;
    }

    public long getOrderId() {
        return orderId;
    }

    public String getDecision() {
        return decision;
    }

    public String getComment() {
        return comment;
    }

    public String getOtpCode() {
        return otpCode;
    }

    public String getAuthorizerSignature() {
        return authorizerSignature;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put(OrderProtocol.FIELD_ORDER_ID, orderId);
        map.put(OrderProtocol.FIELD_DECISION, decision);
        map.put(OrderProtocol.FIELD_COMMENT, comment);
        map.put(OrderProtocol.FIELD_OTP_CODE, otpCode);
        map.put(OrderProtocol.FIELD_AUTHORIZER_SIGNATURE, authorizerSignature);
        return map;
    }

    public String toJson() {
        return MiniJson.toJson(toMap());
    }

    public static OrderDecisionRequest fromMap(Map<String, Object> obj) {
        Object rawComment = obj.get(OrderProtocol.FIELD_COMMENT);
        String commentStr = (rawComment instanceof String) ? (String) rawComment : EMPTY_COMMENT;
        return new OrderDecisionRequest(
                MiniJson.requireLong(obj, OrderProtocol.FIELD_ORDER_ID),
                MiniJson.requireString(obj, OrderProtocol.FIELD_DECISION),
                commentStr,
                MiniJson.requireString(obj, OrderProtocol.FIELD_OTP_CODE),
                MiniJson.requireString(obj, OrderProtocol.FIELD_AUTHORIZER_SIGNATURE)
        );
    }

    public static OrderDecisionRequest fromJson(String json) {
        return fromMap(MiniJson.parseObject(json));
    }
}
