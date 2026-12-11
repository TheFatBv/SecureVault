package securevault.proxy.net;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import securevault.common.crypto.HmacUtil;
import securevault.common.net.FrameCodec;
import securevault.common.net.M2mProtocol;
import securevault.common.net.M2mRequest;
import securevault.common.net.M2mResponse;
import securevault.common.security.ReadOnceBytes;

/**
 * Opaquely forwards client frames to SecureVault-Server,
 * signing each M2M request with HmacSHA256 and verifying the response HMAC.
 */
public final class M2mForwarderHandler implements FrameHandler, AutoCloseable {

    private static final int CONNECT_TIMEOUT_MS = 5_000;
    private static final int CORE_SO_TIMEOUT_MS = 15_000;
    private static final byte WIPE_BYTE = 0;

    private static final String LOG_CORE_CONNECT_ERR = "[Proxy] Error connecting to Core: ";
    private static final String LOG_CORE_CLOSED_NO_RESP = "[Proxy] Core closed connection without response (possible M2M rejection).";
    private static final String ERR_HANDLER_CLOSED = "M2mForwarderHandler is closed.";
    private static final String ERR_RESP_TIMESTAMP = "M2M response timestamp outside allowed skew window.";
    private static final String ERR_RESP_HMAC = "Invalid HMAC signature in Core response.";
    private static final String MSG_CORE_UNAVAILABLE = "Communication error with central server.";

    private static final byte[] CORE_UNAVAILABLE_JSON = M2mProtocol.buildErrorJsonBytes(
            M2mProtocol.CODE_INTERNAL_ERROR,
            MSG_CORE_UNAVAILABLE
    );

    private final String coreHost;
    private final int corePort;
    private final String accessKeyId;
    private final byte[] psk;
    private final int maxM2mFrameBytes;
    private volatile boolean closed;

    public M2mForwarderHandler(
            String coreHost,
            int corePort,
            String accessKeyId,
            ReadOnceBytes pskContainer,
            int maxM2mFrameBytes) {
        this.coreHost = coreHost;
        this.corePort = corePort;
        this.accessKeyId = accessKeyId;
        this.psk = pskContainer.consume();
        this.maxM2mFrameBytes = maxM2mFrameBytes;
        this.closed = false;
    }

    @Override
    public byte[] handle(String clientIp, byte[] requestFrame) throws Exception {
        if (closed) {
            throw new IllegalStateException(ERR_HANDLER_CLOSED);
        }

        String clientFrameB64 = Base64.getEncoder().encodeToString(requestFrame);
        long timestampMs = System.currentTimeMillis();
        String nonce = UUID.randomUUID().toString();

        String canonicalReq = M2mProtocol.buildRequestCanonical(
                accessKeyId, timestampMs, nonce, clientIp, clientFrameB64
        );
        String hmacB64 = HmacUtil.generateHmacBase64(psk, canonicalReq);
        M2mRequest m2mRequest = new M2mRequest(
                accessKeyId,
                timestampMs,
                nonce,
                clientIp,
                clientFrameB64,
                hmacB64
        );

        byte[] m2mResponseBytes;
        try (Socket coreSocket = new Socket()) {
            coreSocket.connect(new InetSocketAddress(coreHost, corePort), CONNECT_TIMEOUT_MS);
            coreSocket.setSoTimeout(CORE_SO_TIMEOUT_MS);
            coreSocket.setTcpNoDelay(true);

            FrameCodec.writeFrame(coreSocket.getOutputStream(), m2mRequest.toUtf8Bytes(), maxM2mFrameBytes);
            m2mResponseBytes = FrameCodec.readFrame(coreSocket.getInputStream(), maxM2mFrameBytes);
        } catch (IOException ex) {
            System.err.println(LOG_CORE_CONNECT_ERR + ex.getMessage());
            return CORE_UNAVAILABLE_JSON;
        }

        if (m2mResponseBytes == null) {
            System.err.println(LOG_CORE_CLOSED_NO_RESP);
            return CORE_UNAVAILABLE_JSON;
        }

        M2mResponse m2mResponse = M2mResponse.fromUtf8Bytes(m2mResponseBytes);
        if (Math.abs(System.currentTimeMillis() - m2mResponse.getProxyTimestampMs()) > M2mProtocol.MAX_CLOCK_SKEW_MS) {
            throw new SecurityException(ERR_RESP_TIMESTAMP);
        }

        if (!HmacUtil.verifyHmacBase64(psk, m2mResponse.getSigningData(), m2mResponse.getHmac())) {
            throw new SecurityException(ERR_RESP_HMAC);
        }

        return Base64.getDecoder().decode(m2mResponse.getResponseFrameBase64());
    }

    @Override
    public void close() {
        if (!closed) {
            Arrays.fill(psk, WIPE_BYTE);
            closed = true;
        }
    }
}
