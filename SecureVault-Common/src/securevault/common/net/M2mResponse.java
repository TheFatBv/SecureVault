package securevault.common.net;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import securevault.common.util.MiniJson;

/**
 * Immutable DTO representing an authenticated M2M response envelope (Core -&gt; Proxy).
 * Provides canonical signing-data assembly via {@link #getSigningData()}.
 */
public final class M2mResponse {

    private final long proxyTimestampMs;
    private final String proxyNonce;
    private final String responseFrameBase64;
    private final String hmac;

    public M2mResponse(
            long proxyTimestampMs,
            String proxyNonce,
            String responseFrameBase64,
            String hmac) {
        this.proxyTimestampMs = proxyTimestampMs;
        this.proxyNonce = proxyNonce;
        this.responseFrameBase64 = responseFrameBase64;
        this.hmac = hmac;
    }

    public long getProxyTimestampMs() {
        return proxyTimestampMs;
    }

    public String getProxyNonce() {
        return proxyNonce;
    }

    public String getResponseFrameBase64() {
        return responseFrameBase64;
    }

    public String getHmac() {
        return hmac;
    }

    public String getSigningData() {
        return M2mProtocol.buildResponseCanonical(
                proxyTimestampMs,
                proxyNonce,
                responseFrameBase64
        );
    }

    public String toJson() {
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put(M2mProtocol.FIELD_PROXY_TIMESTAMP_MS, proxyTimestampMs);
        envelope.put(M2mProtocol.FIELD_PROXY_NONCE, proxyNonce);
        envelope.put(M2mProtocol.FIELD_RESPONSE_FRAME_B64, responseFrameBase64);
        envelope.put(M2mProtocol.FIELD_HMAC, hmac);
        return MiniJson.toJson(envelope);
    }

    public byte[] toUtf8Bytes() {
        return toJson().getBytes(StandardCharsets.UTF_8);
    }

    public static M2mResponse fromJson(String json) {
        Map<String, Object> obj = MiniJson.parseObject(json);
        return new M2mResponse(
                MiniJson.requireLong(obj, M2mProtocol.FIELD_PROXY_TIMESTAMP_MS),
                MiniJson.requireString(obj, M2mProtocol.FIELD_PROXY_NONCE),
                MiniJson.requireString(obj, M2mProtocol.FIELD_RESPONSE_FRAME_B64),
                MiniJson.requireString(obj, M2mProtocol.FIELD_HMAC)
        );
    }

    public static M2mResponse fromUtf8Bytes(byte[] rawBytes) {
        return fromJson(new String(rawBytes, StandardCharsets.UTF_8));
    }
}
