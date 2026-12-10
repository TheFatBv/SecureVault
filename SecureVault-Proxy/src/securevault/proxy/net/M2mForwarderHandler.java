package securevault.proxy.net;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import securevault.common.crypto.HmacUtil;
import securevault.common.net.FrameCodec;
import securevault.common.net.M2mProtocol;
import securevault.common.security.ReadOnceBytes;
import securevault.common.util.MiniJson;

/**
 * Reenvía de forma opaca las tramas de clientes hacia SecureVault-Server,
 * firmando cada petición con HmacSHA256 y validando la firma de la respuesta.
 */
public final class M2mForwarderHandler implements FrameHandler, AutoCloseable {

    private static final int CONNECT_TIMEOUT_MS = 5_000;
    private static final int CORE_SO_TIMEOUT_MS = 15_000;
    private static final byte WIPE_BYTE = 0;

    private static final String LOG_CORE_CONNECT_ERR = "[Proxy] Error conectando con Core: ";
    private static final String LOG_CORE_CLOSED_NO_RESP = "[Proxy] El Core cerró la conexión sin respuesta (posible rechazo M2M).";
    private static final String ERR_HANDLER_CLOSED = "M2mForwarderHandler cerrado.";
    private static final String ERR_RESP_TIMESTAMP = "Timestamp de respuesta M2M fuera de ventana.";
    private static final String ERR_RESP_HMAC = "Firma HMAC inválida en respuesta del Core.";
    private static final String MSG_CORE_UNAVAILABLE = "Error de comunicación con el servidor central.";

    private static final byte[] CORE_UNAVAILABLE_JSON = buildErrorJsonBytes(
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
        byte[] macBytes = HmacUtil.sign(psk, canonicalReq.getBytes(StandardCharsets.UTF_8));
        String hmacB64 = Base64.getEncoder().encodeToString(macBytes);

        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put(M2mProtocol.FIELD_ACCESS_KEY_ID, accessKeyId);
        envelope.put(M2mProtocol.FIELD_PROXY_TIMESTAMP_MS, timestampMs);
        envelope.put(M2mProtocol.FIELD_PROXY_NONCE, nonce);
        envelope.put(M2mProtocol.FIELD_CLIENT_IP, clientIp);
        envelope.put(M2mProtocol.FIELD_CLIENT_FRAME_B64, clientFrameB64);
        envelope.put(M2mProtocol.FIELD_HMAC, hmacB64);

        byte[] m2mPayload = MiniJson.toJson(envelope).getBytes(StandardCharsets.UTF_8);

        byte[] m2mResponseBytes;
        try (Socket coreSocket = new Socket()) {
            coreSocket.connect(new InetSocketAddress(coreHost, corePort), CONNECT_TIMEOUT_MS);
            coreSocket.setSoTimeout(CORE_SO_TIMEOUT_MS);
            coreSocket.setTcpNoDelay(true);

            FrameCodec.writeFrame(coreSocket.getOutputStream(), m2mPayload, maxM2mFrameBytes);
            m2mResponseBytes = FrameCodec.readFrame(coreSocket.getInputStream(), maxM2mFrameBytes);
        } catch (IOException ex) {
            System.err.println(LOG_CORE_CONNECT_ERR + ex.getMessage());
            return CORE_UNAVAILABLE_JSON;
        }

        if (m2mResponseBytes == null) {
            System.err.println(LOG_CORE_CLOSED_NO_RESP);
            return CORE_UNAVAILABLE_JSON;
        }

        Map<String, Object> respObj = MiniJson.parseObject(new String(m2mResponseBytes, StandardCharsets.UTF_8));
        long respTs = MiniJson.requireLong(respObj, M2mProtocol.FIELD_PROXY_TIMESTAMP_MS);
        String respNonce = MiniJson.requireString(respObj, M2mProtocol.FIELD_PROXY_NONCE);
        String respFrameB64 = MiniJson.requireString(respObj, M2mProtocol.FIELD_RESPONSE_FRAME_B64);
        String respHmacB64 = MiniJson.requireString(respObj, M2mProtocol.FIELD_HMAC);

        if (Math.abs(System.currentTimeMillis() - respTs) > M2mProtocol.MAX_CLOCK_SKEW_MS) {
            throw new SecurityException(ERR_RESP_TIMESTAMP);
        }

        String respCanonical = M2mProtocol.buildResponseCanonical(respTs, respNonce, respFrameB64);
        byte[] actualMac = Base64.getDecoder().decode(respHmacB64);
        if (!HmacUtil.verify(psk, respCanonical.getBytes(StandardCharsets.UTF_8), actualMac)) {
            throw new SecurityException(ERR_RESP_HMAC);
        }

        return Base64.getDecoder().decode(respFrameB64);
    }

    @Override
    public void close() {
        if (!closed) {
            Arrays.fill(psk, WIPE_BYTE);
            closed = true;
        }
    }

    private static byte[] buildErrorJsonBytes(String code, String message) {
        Map<String, Object> err = new LinkedHashMap<>();
        err.put(M2mProtocol.FIELD_STATUS, M2mProtocol.STATUS_ERROR);
        err.put(M2mProtocol.FIELD_CODE, code);
        err.put(M2mProtocol.FIELD_MESSAGE, message);
        return MiniJson.toJson(err).getBytes(StandardCharsets.UTF_8);
    }
}
