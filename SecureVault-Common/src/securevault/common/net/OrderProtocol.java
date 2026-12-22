package securevault.common.net;

/**
 * Protocol constants for financial order actions, JSON fields, validation limits,
 * and standard response codes (frozen contract v1.0).
 */
public final class OrderProtocol {

    public static final String ACTION_ORDER_CREATE = "ORDER_CREATE";
    public static final String ACTION_ORDER_LIST_PENDING = "ORDER_LIST_PENDING";
    public static final String ACTION_ORDER_GET_DETAIL = "ORDER_GET_DETAIL";
    public static final String ACTION_ORDER_DECIDE = "ORDER_DECIDE";

    public static final String FIELD_ACTION = "action";
    public static final String FIELD_TOKEN = "token";
    public static final String FIELD_TIMESTAMP_MS = "timestampMs";
    public static final String FIELD_NONCE = "nonce";
    public static final String FIELD_DATA = "data";

    public static final String FIELD_ORDER_ID = "orderId";
    public static final String FIELD_FOLIO = "folio";
    public static final String FIELD_AMOUNT = "amount";
    public static final String FIELD_BENEFICIARY = "beneficiary";
    public static final String FIELD_DESCRIPTION = "description";
    public static final String FIELD_FILES = "files";
    public static final String FIELD_FILENAME = "filename";
    public static final String FIELD_MIME_TYPE = "mimeType";
    public static final String FIELD_CONTENT_B64 = "contentBase64";
    public static final String FIELD_SHA256 = "sha256";
    public static final String FIELD_SIZE_BYTES = "sizeBytes";
    public static final String FIELD_FILE_INDEX = "fileIndex";
    public static final String FIELD_CANONICAL_HASH = "canonicalOrderHash";
    public static final String FIELD_REQUESTER_SIGNATURE = "requesterSignature";
    public static final String FIELD_REQUESTER_SIGNATURE_VALID = "requesterSignatureValid";
    public static final String FIELD_REQUESTER_ID = "requesterId";
    public static final String FIELD_REQUESTER_USERNAME = "requesterUsername";
    public static final String FIELD_STATUS = "status";
    public static final String FIELD_ORDER_STATUS = "orderStatus";
    public static final String FIELD_CREATED_AT_MS = "createdAtMs";

    public static final String FIELD_DECISION = "decision";
    public static final String FIELD_COMMENT = "comment";
    public static final String FIELD_OTP_CODE = "otpCode";
    public static final String FIELD_MFA_CHALLENGE_ID = "mfaChallengeId";
    public static final String FIELD_AUTHORIZER_SIGNATURE = "authorizerSignature";
    public static final String FIELD_AUTHORIZER_ID = "authorizerId";
    public static final String FIELD_DECIDED_AT_MS = "decidedAtMs";

    public static final String FIELD_PAGE = "page";
    public static final String FIELD_PAGE_SIZE = "pageSize";
    public static final String FIELD_ORDERS = "orders";

    public static final String DECISION_APPROVED = "APPROVED";
    public static final String DECISION_REJECTED = "REJECTED";

    public static final String STATUS_PENDING = "PENDING";
    public static final String STATUS_AUTHORIZED = "AUTHORIZED";
    public static final String STATUS_REJECTED = "REJECTED";

    public static final String CODE_OK = "200_OK";
    public static final String CODE_BAD_REQUEST = "400_BAD_REQUEST";
    public static final String CODE_UNAUTHORIZED = "401_UNAUTHORIZED";
    public static final String CODE_FORBIDDEN = "403_FORBIDDEN";
    public static final String CODE_SOD_VIOLATION = "403_SOD_VIOLATION";
    public static final String CODE_INVALID_SIGNATURE = "403_INVALID_SIGNATURE";
    public static final String CODE_REPLAY_DETECTED = "409_REPLAY_DETECTED";
    public static final String CODE_INTERNAL_ERROR = "500_INTERNAL_ERROR";

    public static final int MIN_ATTACHMENTS = 1;
    public static final int MAX_ATTACHMENTS = 3;
    public static final int MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
    public static final long CLIENT_MAX_CLOCK_SKEW_MS = 60_000L;
    public static final long CLIENT_NONCE_TTL_MS = 120_000L;
    public static final int DEFAULT_PAGE = 1;
    public static final int DEFAULT_PAGE_SIZE = 20;
    public static final int MAX_PAGE_SIZE = 100;

    private OrderProtocol() {
    }
}
