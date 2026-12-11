package securevault.common.net;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import securevault.common.util.MiniJson;

/**
 * Immutable DTO representing an authenticated M2M request envelope (Proxy -&gt; Core).
 * Provides canonical signing-data assembly via {@link #getSigningData()}.
 */
public final class M2mRequest {

    private final String accessKeyId;
    private final long proxyTimestampMs;
    private final String proxyNonce;
    private final String clientIp;
    private final String clientFrameBase64;
    private final String hmac;

    public M2mRequest(
            String accessKeyId,
            long proxyTimestampMs,
            String proxyNonce,
            String clientIp,
            String clientFrameBase64,
            String hmac) {
        this.accessKeyId = accessKeyId;
        this.proxyTimestampMs = proxyTimestampMs;
        this.proxyNonce = proxyNonce;
        this.clientIp = clientIp;
        this.clientFrameBase64 = clientFrameBase64;
        this.hmac = hmac;
    }

    public String getAccessKeyId() {
        return accessKeyId;
    }

    public long getProxyTimestampMs() {
        return proxyTimestampMs;
    }

    public String getProxyNonce() {
        return proxyNonce;
    }

    public String getClientIp() {
        return clientIp;
    }

    public String getClientFrameBase64() {
        return clientFrameBase64;
    }

    public String getHmac() {
        return hmac;
    }

    public String getSigningData() {
        return M2mProtocol.buildRequestCanonical(
                accessKeyId,
                proxyTimestampMs,
                proxyNonce,
                clientIp,
                clientFrameBase64
        );
    }

    public String toJson() {
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put(M2mProtocol.FIELD_ACCESS_KEY_ID, accessKeyId);
        envelope.put(M2mProtocol.FIELD_PROXY_TIMESTAMP_MS, proxyTimestampMs);
        envelope.put(M2mProtocol.FIELD_PROXY_NONCE, proxyNonce);
        envelope.put(M2mProtocol.FIELD_CLIENT_IP, clientIp);
        envelope.put(M2mProtocol.FIELD_CLIENT_FRAME_B64, clientFrameBase64);
        envelope.put(M2mProtocol.FIELD_HMAC, hmac);
        return MiniJson.toJson(envelope);
    }

    public byte[] toUtf8Bytes() {
        return toJson().getBytes(StandardCharsets.UTF_8);
    }

    public static M2mRequest fromJson(String json) {
        Map<String, Object> obj = MiniJson.parseObject(json);
        return new M2mRequest(
                MiniJson.requireString(obj, M2mProtocol.FIELD_ACCESS_KEY_ID),
                MiniJson.requireLong(obj, M2mProtocol.FIELD_PROXY_TIMESTAMP_MS),
                MiniJson.requireString(obj, M2mProtocol.FIELD_PROXY_NONCE),
                MiniJson.requireString(obj, M2mProtocol.FIELD_CLIENT_IP),
                MiniJson.requireString(obj, M2mProtocol.FIELD_CLIENT_FRAME_B64),
                MiniJson.requireString(obj, M2mProtocol.FIELD_HMAC)
        );
    }

    public static M2mRequest fromUtf8Bytes(byte[] rawBytes) {
        return fromJson(new String(rawBytes, StandardCharsets.UTF_8));
    }
}
