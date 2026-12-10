package securevault.server.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.HmacUtil;
import securevault.common.net.M2mProtocol;
import securevault.common.security.ReadOnceBytes;
import securevault.common.util.MiniJson;

/**
 * Valida sobres M2M Proxy -&gt; Core (accessKeyId, timestamp, nonce, HmacSHA256)
 * y firma las respuestas M2M Core -&gt; Proxy.
 */
public final class M2mAuthenticator implements AutoCloseable {

    private static final byte WIPE_BYTE = 0;

    private static final String ERR_CLOSED = "M2mAuthenticator cerrado.";
    private static final String ERR_INVALID_ACCESS_KEY = "accessKeyId M2M inválido.";
    private static final String ERR_TIMESTAMP_SKEW = "proxyTimestampMs fuera de ventana permitida.";
    private static final String ERR_REPLAY_NONCE = "Replay detectado en proxyNonce.";
    private static final String ERR_INVALID_HMAC = "Firma HMAC M2M inválida.";

    private final byte[] expectedAccessKeyBytes;
    private final byte[] psk;
    private final NonceReplayCache nonceCache;
    private volatile boolean closed;

    public M2mAuthenticator(String expectedAccessKeyId, ReadOnceBytes pskContainer, NonceReplayCache nonceCache) {
        this.expectedAccessKeyBytes = expectedAccessKeyId.getBytes(StandardCharsets.UTF_8);
        this.psk = pskContainer.consume();
        this.nonceCache = nonceCache;
        this.closed = false;
    }

    public VerifiedM2mRequest verifyAndExtract(byte[] rawM2mFrame) throws CryptoException {
        if (closed) {
            throw new IllegalStateException(ERR_CLOSED);
        }
        String json = new String(rawM2mFrame, StandardCharsets.UTF_8);
        Map<String, Object> obj = MiniJson.parseObject(json);

        String accessKeyId = MiniJson.requireString(obj, M2mProtocol.FIELD_ACCESS_KEY_ID);
        long timestampMs = MiniJson.requireLong(obj, M2mProtocol.FIELD_PROXY_TIMESTAMP_MS);
        String nonce = MiniJson.requireString(obj, M2mProtocol.FIELD_PROXY_NONCE);
        String clientIp = MiniJson.requireString(obj, M2mProtocol.FIELD_CLIENT_IP);
        String clientFrameB64 = MiniJson.requireString(obj, M2mProtocol.FIELD_CLIENT_FRAME_B64);
        String hmacB64 = MiniJson.requireString(obj, M2mProtocol.FIELD_HMAC);

        if (!MessageDigest.isEqual(expectedAccessKeyBytes, accessKeyId.getBytes(StandardCharsets.UTF_8))) {
            throw new SecurityException(ERR_INVALID_ACCESS_KEY);
        }
        if (Math.abs(System.currentTimeMillis() - timestampMs) > M2mProtocol.MAX_CLOCK_SKEW_MS) {
            throw new SecurityException(ERR_TIMESTAMP_SKEW);
        }
        if (!nonceCache.registerIfFresh(nonce, M2mProtocol.NONCE_TTL_MS)) {
            throw new SecurityException(ERR_REPLAY_NONCE);
        }

        String canonical = M2mProtocol.buildRequestCanonical(
                accessKeyId, timestampMs, nonce, clientIp, clientFrameB64
        );
        byte[] actualMac = Base64.getDecoder().decode(hmacB64);
        if (!HmacUtil.verify(psk, canonical.getBytes(StandardCharsets.UTF_8), actualMac)) {
            throw new SecurityException(ERR_INVALID_HMAC);
        }

        byte[] clientFrameBytes = Base64.getDecoder().decode(clientFrameB64);
        return new VerifiedM2mRequest(clientIp, clientFrameBytes);
    }

    public byte[] buildSignedResponse(byte[] responseFrameBytes) throws CryptoException {
        if (closed) {
            throw new IllegalStateException(ERR_CLOSED);
        }
        long timestampMs = System.currentTimeMillis();
        String nonce = UUID.randomUUID().toString();
        String respFrameB64 = Base64.getEncoder().encodeToString(responseFrameBytes);
        String canonical = M2mProtocol.buildResponseCanonical(timestampMs, nonce, respFrameB64);
        String hmacB64 = Base64.getEncoder().encodeToString(
                HmacUtil.sign(psk, canonical.getBytes(StandardCharsets.UTF_8))
        );

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put(M2mProtocol.FIELD_PROXY_TIMESTAMP_MS, timestampMs);
        resp.put(M2mProtocol.FIELD_PROXY_NONCE, nonce);
        resp.put(M2mProtocol.FIELD_RESPONSE_FRAME_B64, respFrameB64);
        resp.put(M2mProtocol.FIELD_HMAC, hmacB64);

        return MiniJson.toJson(resp).getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public void close() {
        if (!closed) {
            Arrays.fill(psk, WIPE_BYTE);
            closed = true;
        }
    }

    public static final class VerifiedM2mRequest {

        private final String clientIp;
        private final byte[] clientFrameBytes;

        public VerifiedM2mRequest(String clientIp, byte[] clientFrameBytes) {
            this.clientIp = clientIp;
            this.clientFrameBytes = clientFrameBytes;
        }

        public String getClientIp() {
            return clientIp;
        }

        public byte[] getClientFrameBytes() {
            return clientFrameBytes;
        }
    }
}
