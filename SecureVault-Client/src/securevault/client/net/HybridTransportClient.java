package securevault.client.net;

import java.io.FileInputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;
import securevault.client.config.ClientConfig;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.net.FrameCodec;
import securevault.common.net.M2mProtocol;
import securevault.common.security.ReadOnceChars;
import securevault.common.util.MiniJson;

/**
 * Hybrid TCP/TLS 1.2 client transport:
 * AES-256-GCM (ephemeral key + random IV per request) + RSA-2048 OAEP-SHA256 key wrap.
 */
public final class HybridTransportClient {

    private static final String TLS_PROTOCOL_V12 = "TLSv1.2";
    private static final String KEYSTORE_TYPE_JKS = "JKS";
    private static final String KEYSTORE_TYPE_PKCS12 = "PKCS12";
    private static final String EXT_P12 = ".p12";
    private static final String EXT_PFX = ".pfx";
    private static final char WIPE_CHAR = '\0';

    private final ClientConfig config;
    private final SSLSocketFactory sslSocketFactory;

    public HybridTransportClient(ClientConfig config) throws IOException, GeneralSecurityException {
        this.config = config;
        this.sslSocketFactory = config.isTlsEnabled() ? createSslSocketFactory(config) : null;
    }

    public ClientResponse send(
            String action,
            char[] tokenChars,
            Map<String, String> publicFields,
            Map<String, ReadOnceChars> secretFields) throws IOException, CryptoException {
        byte[] aesKey = AesGcmUtil.generateRandomKey();
        byte[] reqIv = AesGcmUtil.generateRandomIv();
        byte[] innerPlaintext = null;

        try {
            long timestampMs = System.currentTimeMillis();
            String nonce = UUID.randomUUID().toString();
            innerPlaintext = ReadOnceJsonWriter.serializeInnerPayload(
                    action, tokenChars, timestampMs, nonce, publicFields, secretFields);

            byte[] ciphertext = AesGcmUtil.encrypt(aesKey, reqIv, innerPlaintext);
            AesGcmUtil.wipe(innerPlaintext);
            innerPlaintext = null;

            byte[] encryptedAesKey = RsaCryptoUtil.encryptOaep(config.getCorePublicKey(), aesKey);

            Map<String, Object> outerEnvelope = new LinkedHashMap<>();
            outerEnvelope.put(ClientProtocol.FIELD_PROTOCOL_VERSION, ClientProtocol.PROTOCOL_VERSION);
            outerEnvelope.put(ClientProtocol.FIELD_ENCRYPTED_AES_KEY,
                    Base64.getEncoder().encodeToString(encryptedAesKey));
            outerEnvelope.put(ClientProtocol.FIELD_IV,
                    Base64.getEncoder().encodeToString(reqIv));
            outerEnvelope.put(ClientProtocol.FIELD_CIPHERTEXT,
                    Base64.getEncoder().encodeToString(ciphertext));

            byte[] outerBytes = MiniJson.toJson(outerEnvelope).getBytes(StandardCharsets.UTF_8);
            byte[] responseBytes = exchangeFrame(outerBytes);
            if (responseBytes == null) {
                throw new IOException("Server closed connection without response.");
            }

            return decodeResponse(aesKey, responseBytes);
        } finally {
            AesGcmUtil.wipe(aesKey);
            AesGcmUtil.wipe(innerPlaintext);
        }
    }

    /**
     * Sends a structured JSON {@code data} payload using caller-provided {@code timestampMs}
     * and {@code nonce} (required when those exact values are covered by an RSA digital signature).
     */
    public ClientResponse sendStructured(
            String action,
            char[] tokenChars,
            long timestampMs,
            String nonce,
            Map<String, Object> data) throws IOException, CryptoException {
        byte[] aesKey = AesGcmUtil.generateRandomKey();
        byte[] reqIv = AesGcmUtil.generateRandomIv();
        byte[] innerPlaintext = null;

        try {
            String rawDataJson = data == null ? "{}" : MiniJson.toJson(data);
            innerPlaintext = ReadOnceJsonWriter.serializeStructuredInnerPayload(
                    action, tokenChars, timestampMs, nonce, rawDataJson);

            byte[] ciphertext = AesGcmUtil.encrypt(aesKey, reqIv, innerPlaintext);
            AesGcmUtil.wipe(innerPlaintext);
            innerPlaintext = null;

            byte[] encryptedAesKey = RsaCryptoUtil.encryptOaep(config.getCorePublicKey(), aesKey);

            Map<String, Object> outerEnvelope = new LinkedHashMap<>();
            outerEnvelope.put(ClientProtocol.FIELD_PROTOCOL_VERSION, ClientProtocol.PROTOCOL_VERSION);
            outerEnvelope.put(ClientProtocol.FIELD_ENCRYPTED_AES_KEY,
                    Base64.getEncoder().encodeToString(encryptedAesKey));
            outerEnvelope.put(ClientProtocol.FIELD_IV,
                    Base64.getEncoder().encodeToString(reqIv));
            outerEnvelope.put(ClientProtocol.FIELD_CIPHERTEXT,
                    Base64.getEncoder().encodeToString(ciphertext));

            byte[] outerBytes = MiniJson.toJson(outerEnvelope).getBytes(StandardCharsets.UTF_8);
            byte[] responseBytes = exchangeFrame(outerBytes);
            if (responseBytes == null) {
                throw new IOException("Server closed connection without response.");
            }

            return decodeResponse(aesKey, responseBytes);
        } finally {
            AesGcmUtil.wipe(aesKey);
            AesGcmUtil.wipe(innerPlaintext);
        }
    }

    private byte[] exchangeFrame(byte[] requestBytes) throws IOException {
        try (Socket socket = openSocket()) {
            socket.setSoTimeout(config.getSoTimeoutMs());
            socket.setTcpNoDelay(true);
            FrameCodec.writeFrame(socket.getOutputStream(), requestBytes, config.getMaxFrameBytes());
            return FrameCodec.readFrame(socket.getInputStream(), config.getMaxFrameBytes());
        }
    }

    private Socket openSocket() throws IOException {
        InetSocketAddress target = new InetSocketAddress(config.getProxyHost(), config.getProxyPort());
        if (!config.isTlsEnabled()) {
            Socket plain = new Socket();
            plain.connect(target, config.getConnectTimeoutMs());
            return plain;
        }
        SSLSocket ssl = (SSLSocket) sslSocketFactory.createSocket();
        ssl.connect(target, config.getConnectTimeoutMs());
        ssl.setEnabledProtocols(new String[]{TLS_PROTOCOL_V12});
        ssl.startHandshake();
        return ssl;
    }

    private static ClientResponse decodeResponse(byte[] aesKey, byte[] responseBytes) throws CryptoException {
        String rawJson = new String(responseBytes, StandardCharsets.UTF_8);
        Map<String, Object> outer = MiniJson.parseObject(rawJson);

        // Edge errors generated directly by Proxy (e.g., 429_RATE_LIMIT, 400_BAD_REQUEST, 500_INTERNAL_ERROR)
        if (!outer.containsKey(ClientProtocol.FIELD_CIPHERTEXT)
                && outer.containsKey(M2mProtocol.FIELD_STATUS)
                && outer.containsKey(M2mProtocol.FIELD_CODE)) {
            return ClientResponse.fromJsonMap(outer);
        }

        String ivB64 = MiniJson.requireString(outer, ClientProtocol.FIELD_IV);
        String ctB64 = MiniJson.requireString(outer, ClientProtocol.FIELD_CIPHERTEXT);

        byte[] respIv = Base64.getDecoder().decode(ivB64);
        byte[] respCiphertext = Base64.getDecoder().decode(ctB64);
        byte[] plainBytes = AesGcmUtil.decrypt(aesKey, respIv, respCiphertext);
        try {
            String plainJson = new String(plainBytes, StandardCharsets.UTF_8);
            Map<String, Object> payload = MiniJson.parseObject(plainJson);
            return ClientResponse.fromJsonMap(payload);
        } finally {
            AesGcmUtil.wipe(plainBytes);
        }
    }

    private static SSLSocketFactory createSslSocketFactory(ClientConfig config)
            throws IOException, GeneralSecurityException {
        char[] tsPass = config.getTrustStorePassword().consume();
        String tsPath = config.getTrustStorePath();
        try (FileInputStream fis = new FileInputStream(tsPath)) {
            String lower = tsPath.trim().toLowerCase(Locale.ROOT);
            String storeType = (lower.endsWith(EXT_P12) || lower.endsWith(EXT_PFX))
                    ? KEYSTORE_TYPE_PKCS12
                    : KEYSTORE_TYPE_JKS;
            KeyStore ts = KeyStore.getInstance(storeType);
            ts.load(fis, tsPass);
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ts);
            SSLContext ctx = SSLContext.getInstance(TLS_PROTOCOL_V12);
            ctx.init(null, tmf.getTrustManagers(), null);
            return ctx.getSocketFactory();
        } finally {
            Arrays.fill(tsPass, WIPE_CHAR);
        }
    }
}
