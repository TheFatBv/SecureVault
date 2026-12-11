package securevault.common.net;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import securevault.common.util.MiniJson;

/**
 * Canonical constants and helpers for the Proxy &lt;-&gt; Core M2M protocol (v1.0).
 */
public final class M2mProtocol {

    public static final String FIELD_ACCESS_KEY_ID = "accessKeyId";
    public static final String FIELD_PROXY_TIMESTAMP_MS = "proxyTimestampMs";
    public static final String FIELD_PROXY_NONCE = "proxyNonce";
    public static final String FIELD_CLIENT_IP = "clientIp";
    public static final String FIELD_CLIENT_FRAME_B64 = "clientFrameBase64";
    public static final String FIELD_RESPONSE_FRAME_B64 = "responseFrameBase64";
    public static final String FIELD_HMAC = "hmac";

    public static final String FIELD_ACTION = "action";
    public static final String FIELD_STATUS = "status";
    public static final String FIELD_CODE = "code";
    public static final String FIELD_MESSAGE = "message";
    public static final String FIELD_TIMESTAMP_MS = "timestampMs";
    public static final String FIELD_DATA = "data";

    public static final String STATUS_OK = "OK";
    public static final String STATUS_ERROR = "ERROR";
    public static final String CODE_OK = "200_OK";
    public static final String CODE_BAD_REQUEST = "400_BAD_REQUEST";
    public static final String CODE_RATE_LIMIT = "429_RATE_LIMIT";
    public static final String CODE_INTERNAL_ERROR = "500_INTERNAL_ERROR";

    public static final long MAX_CLOCK_SKEW_MS = 30_000L;
    public static final long NONCE_TTL_MS = 60_000L;

    private static final String CANONICAL_SEPARATOR = "|";

    private M2mProtocol() {
    }

    /**
     * Canonical signing string for Proxy -&gt; Core:
     * {@code accessKeyId|proxyTimestampMs|proxyNonce|clientIp|clientFrameBase64}
     */
    public static String buildRequestCanonical(
            String accessKeyId,
            long proxyTimestampMs,
            String proxyNonce,
            String clientIp,
            String clientFrameBase64) {
        return accessKeyId
                + CANONICAL_SEPARATOR + proxyTimestampMs
                + CANONICAL_SEPARATOR + proxyNonce
                + CANONICAL_SEPARATOR + clientIp
                + CANONICAL_SEPARATOR + clientFrameBase64;
    }

    /**
     * Canonical signing string for Core -&gt; Proxy:
     * {@code proxyTimestampMs|proxyNonce|responseFrameBase64}
     */
    public static String buildResponseCanonical(
            long proxyTimestampMs,
            String proxyNonce,
            String responseFrameBase64) {
        return proxyTimestampMs
                + CANONICAL_SEPARATOR + proxyNonce
                + CANONICAL_SEPARATOR + responseFrameBase64;
    }

    /**
     * Builds a UTF-8 JSON error payload without hardcoded raw JSON strings.
     */
    public static byte[] buildErrorJsonBytes(String code, String message) {
        Map<String, Object> err = new LinkedHashMap<>();
        err.put(FIELD_STATUS, STATUS_ERROR);
        err.put(FIELD_CODE, code);
        err.put(FIELD_MESSAGE, message);
        return MiniJson.toJson(err).getBytes(StandardCharsets.UTF_8);
    }
}
