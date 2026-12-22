package securevault.server.service;

/**
 * Security audit hook invoked on critical order and security events.
 * Plugs directly into Day 6 SHA-256 hash-chained {@code security_audit_log} persistence.
 */
public interface AuditEventHook {

    String EVENT_ORDER_CREATED = "ORDER_CREATED";
    String EVENT_ORDER_AUTHORIZED = "ORDER_AUTHORIZED";
    String EVENT_ORDER_REJECTED = "ORDER_REJECTED";
    String EVENT_SIGNATURE_INVALID = "SIGNATURE_INVALID";
    String EVENT_SOD_VIOLATION = "SOD_VIOLATION";
    String EVENT_MFA_FAILED = "MFA_FAILED";
    String EVENT_ACCOUNT_LOCKED = "ACCOUNT_LOCKED";

    String RESULT_SUCCESS = "SUCCESS";
    String RESULT_DENIED = "DENIED";
    String RESULT_ALERT = "ALERT";

    AuditEventHook NO_OP = new AuditEventHook() {
        @Override
        public void recordEvent(
                String eventCode,
                Integer userId,
                String result,
                String sourceIp,
                String details,
                Long orderId) {
            // No-op hook until Day 6 AuditService is attached.
        }
    };

    void recordEvent(
            String eventCode,
            Integer userId,
            String result,
            String sourceIp,
            String details,
            Long orderId);
}
