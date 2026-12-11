package securevault.client.net;

import java.util.Collections;
import java.util.Map;
import securevault.common.net.M2mProtocol;
import securevault.common.util.MiniJson;

/**
 * Parsed response from Core (decrypted) or Proxy edge error (plaintext JSON).
 */
public final class ClientResponse {

    private final String status;
    private final String code;
    private final String message;
    private final long timestampMs;
    private final Map<String, Object> data;

    public ClientResponse(
            String status,
            String code,
            String message,
            long timestampMs,
            Map<String, Object> data) {
        this.status = status;
        this.code = code;
        this.message = message;
        this.timestampMs = timestampMs;
        this.data = data == null ? Collections.<String, Object>emptyMap() : Collections.unmodifiableMap(data);
    }

    @SuppressWarnings("unchecked")
    public static ClientResponse fromJsonMap(Map<String, Object> obj) {
        String status = MiniJson.requireString(obj, M2mProtocol.FIELD_STATUS);
        String code = MiniJson.requireString(obj, M2mProtocol.FIELD_CODE);
        Object rawMsg = obj.get(M2mProtocol.FIELD_MESSAGE);
        String message = rawMsg instanceof String ? (String) rawMsg : "";
        Object rawTs = obj.get(M2mProtocol.FIELD_TIMESTAMP_MS);
        long timestampMs = rawTs instanceof Number ? ((Number) rawTs).longValue() : 0L;
        Object rawData = obj.get(M2mProtocol.FIELD_DATA);
        Map<String, Object> data = rawData instanceof Map
                ? (Map<String, Object>) rawData
                : Collections.<String, Object>emptyMap();
        return new ClientResponse(status, code, message, timestampMs, data);
    }

    public boolean isSuccess() {
        return M2mProtocol.STATUS_OK.equals(status) && M2mProtocol.CODE_OK.equals(code);
    }

    public String getStatus() {
        return status;
    }

    public String getCode() {
        return code;
    }

    public String getMessage() {
        return message;
    }

    public long getTimestampMs() {
        return timestampMs;
    }

    public Map<String, Object> getData() {
        return data;
    }

    public String requireDataString(String key) {
        return MiniJson.requireString(data, key);
    }

    public long getOptionalDataLong(String key, long fallback) {
        Object val = data.get(key);
        return val instanceof Number ? ((Number) val).longValue() : fallback;
    }
}
