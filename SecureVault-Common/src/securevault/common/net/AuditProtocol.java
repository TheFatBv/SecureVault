package securevault.common.net;

/**
 * Protocol constants for security audit log retrieval, SHA-256 hash-chain
 * verification, and Authorizer Step-Up MFA issuance (Protocol v1.0).
 */
public final class AuditProtocol {

    public static final String ACTION_AUDIT_GET_LOGS = "AUDIT_GET_LOGS";
    public static final String ACTION_AUDIT_VERIFY_CHAIN = "AUDIT_VERIFY_CHAIN";
    public static final String ACTION_AUTH_REQUEST_STEP_UP_MFA = "AUTH_REQUEST_STEP_UP_MFA";

    public static final String FIELD_LIMIT = "limit";
    public static final String FIELD_OFFSET = "offset";
    public static final String FIELD_EVENTS = "events";

    public static final String FIELD_EVENT_ID = "eventId";
    public static final String FIELD_TIMESTAMP_MS = "timestampMs";
    public static final String FIELD_USER_ID = "userId";
    public static final String FIELD_USERNAME = "username";
    public static final String FIELD_EVENT_TYPE_ID = "eventTypeId";
    public static final String FIELD_EVENT_TYPE_CODE = "eventTypeCode";
    public static final String FIELD_SEVERITY = "severity";
    public static final String FIELD_RESULT = "result";
    public static final String FIELD_SOURCE_IP = "sourceIp";
    public static final String FIELD_DETAILS = "details";
    public static final String FIELD_ORDER_ID = "orderId";
    public static final String FIELD_PREVIOUS_HASH = "previousHash";
    public static final String FIELD_CURRENT_HASH = "currentHash";

    public static final String FIELD_CHAIN_VALID = "chainValid";
    public static final String FIELD_TOTAL_CHECKED = "totalRecordsChecked";
    public static final String FIELD_TAMPERED_EVENT_ID = "tamperedEventId";
    public static final String FIELD_REASON = "reason";

    public static final int DEFAULT_LIMIT = 100;
    public static final int MAX_LIMIT = 500;
    public static final int DEFAULT_OFFSET = 0;

    private AuditProtocol() {
    }
}
