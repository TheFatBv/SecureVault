package securevault.server.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.HmacUtil;
import securevault.common.net.M2mProtocol;
import securevault.common.net.M2mRequest;
import securevault.common.net.M2mResponse;
import securevault.common.security.ReadOnceBytes;

/**
 * Validates Proxy -&gt; Core M2M envelopes (accessKeyId, timestamp, nonce, HmacSHA256)
 * and signs Core -&gt; Proxy M2M responses.
 */
public final class M2mAuthenticator implements AutoCloseable {

    private static final byte WIPE_BYTE = 0;

    private static final String ERR_CLOSED = "M2mAuthenticator is closed.";
    private static final String ERR_INVALID_ACCESS_KEY = "Invalid M2M accessKeyId.";
    private static final String ERR_TIMESTAMP_SKEW = "proxyTimestampMs outside allowed skew window.";
    private static final String ERR_REPLAY_NONCE = "Replay detected in proxyNonce.";
    private static final String ERR_INVALID_HMAC = "Invalid M2M HMAC signature.";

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

        M2mRequest request = M2mRequest.fromUtf8Bytes(rawM2mFrame);

        if (!MessageDigest.isEqual(expectedAccessKeyBytes, request.getAccessKeyId().getBytes(StandardCharsets.UTF_8))) {
            throw new SecurityException(ERR_INVALID_ACCESS_KEY);
        }
        if (Math.abs(System.currentTimeMillis() - request.getProxyTimestampMs()) > M2mProtocol.MAX_CLOCK_SKEW_MS) {
            throw new SecurityException(ERR_TIMESTAMP_SKEW);
        }
        if (!nonceCache.registerIfFresh(request.getProxyNonce(), M2mProtocol.NONCE_TTL_MS)) {
            throw new SecurityException(ERR_REPLAY_NONCE);
        }

        if (!HmacUtil.verifyHmacBase64(psk, request.getSigningData(), request.getHmac())) {
            throw new SecurityException(ERR_INVALID_HMAC);
        }

        byte[] clientFrameBytes = Base64.getDecoder().decode(request.getClientFrameBase64());
        return new VerifiedM2mRequest(request.getClientIp(), clientFrameBytes);
    }

    public byte[] buildSignedResponse(byte[] responseFrameBytes) throws CryptoException {
        if (closed) {
            throw new IllegalStateException(ERR_CLOSED);
        }
        long timestampMs = System.currentTimeMillis();
        String nonce = UUID.randomUUID().toString();
        String respFrameB64 = Base64.getEncoder().encodeToString(responseFrameBytes);
        String canonical = M2mProtocol.buildResponseCanonical(timestampMs, nonce, respFrameB64);
        String hmacB64 = HmacUtil.generateHmacBase64(psk, canonical);

        return new M2mResponse(timestampMs, nonce, respFrameB64, hmacB64).toUtf8Bytes();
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
