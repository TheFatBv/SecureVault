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
    private final String mfaChallengeId;

    public OrderDecisionRequest(
            long orderId,
            String decision,
            String comment,
            String otpCode,
            String authorizerSignature) {
        this(orderId, decision, comment, otpCode, authorizerSignature, null);
    }

    public OrderDecisionRequest(
            long orderId,
            String decision,
            String comment,
            String otpCode,
            String authorizerSignature,
            String mfaChallengeId) {
        this.orderId = orderId;
        this.decision = decision;
        this.comment = comment == null ? EMPTY_COMMENT : comment;
        this.otpCode = otpCode;
        this.authorizerSignature = authorizerSignature;
        this.mfaChallengeId = normalizeOptional(mfaChallengeId);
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

    public String getMfaChallengeId() {
        return mfaChallengeId;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = toMapWithoutOtp();
        map.put(OrderProtocol.FIELD_OTP_CODE, otpCode);
        return map;
    }

    public Map<String, Object> toMapWithoutOtp() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put(OrderProtocol.FIELD_ORDER_ID, orderId);
        map.put(OrderProtocol.FIELD_DECISION, decision);
        map.put(OrderProtocol.FIELD_COMMENT, comment);
        if (mfaChallengeId != null) {
            map.put(OrderProtocol.FIELD_MFA_CHALLENGE_ID, mfaChallengeId);
        }
        map.put(OrderProtocol.FIELD_AUTHORIZER_SIGNATURE, authorizerSignature);
        return map;
    }

    public String toJson() {
        return MiniJson.toJson(toMap());
    }

    public static OrderDecisionRequest fromMap(Map<String, Object> obj) {
        Object rawComment = obj.get(OrderProtocol.FIELD_COMMENT);
        String commentStr = (rawComment instanceof String) ? (String) rawComment : EMPTY_COMMENT;
        String challengeIdStr = null;
        if (obj.containsKey(OrderProtocol.FIELD_MFA_CHALLENGE_ID)) {
            Object rawChallengeId = obj.get(OrderProtocol.FIELD_MFA_CHALLENGE_ID);
            if (rawChallengeId != null) {
                if (!(rawChallengeId instanceof String) || ((String) rawChallengeId).trim().isEmpty()) {
                    throw new IllegalArgumentException(
                            "Field '" + OrderProtocol.FIELD_MFA_CHALLENGE_ID + "' must be a non-empty string when provided.");
                }
                challengeIdStr = ((String) rawChallengeId).trim();
            }
        }
        return new OrderDecisionRequest(
                MiniJson.requireLong(obj, OrderProtocol.FIELD_ORDER_ID),
                MiniJson.requireString(obj, OrderProtocol.FIELD_DECISION),
                commentStr,
                MiniJson.requireString(obj, OrderProtocol.FIELD_OTP_CODE),
                MiniJson.requireString(obj, OrderProtocol.FIELD_AUTHORIZER_SIGNATURE),
                challengeIdStr
        );
    }

    private static String normalizeOptional(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    public static OrderDecisionRequest fromJson(String json) {
        return fromMap(MiniJson.parseObject(json));
    }
}
