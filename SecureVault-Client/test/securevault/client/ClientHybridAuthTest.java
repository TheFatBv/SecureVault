package securevault.client;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import securevault.client.config.ClientConfig;
import securevault.client.net.ClientProtocol;
import securevault.client.net.ClientResponse;
import securevault.client.net.HybridTransportClient;
import securevault.client.net.ReadOnceJsonWriter;
import securevault.client.security.AuthService;
import securevault.client.security.ClientSession;
import securevault.client.security.SecurePinBuffer;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.net.FrameCodec;
import securevault.common.net.M2mProtocol;
import securevault.common.security.ReadOnceChars;
import securevault.common.util.MiniJson;

/**
 * Unit and socket integration tests for Day 4 SecureVault-Client components:
 * SecurePinBuffer, ReadOnceJsonWriter, HybridTransportClient (RSA-OAEP + AES-256-GCM),
 * AuthService (AUTH_LOGIN -> AUTH_VERIFY_MFA -> AUTH_LOGOUT), Proxy edge error handling,
 * and AES-GCM response tampering rejection.
 */
public final class ClientHybridAuthTest {

    private static final String LOOPBACK = "127.0.0.1";
    private static final int EPHEMERAL_PORT = 0;
    private static final int SOCKET_TIMEOUT_MS = 5_000;
    private static final int STARTUP_WAIT_MS = 150;

    private static final String TEST_USER = "operator1";
    private static final String TEST_ROLE = "OPERATOR";
    private static final String TEST_CHALLENGE_ID = "chal-998877";
    private static final String TEST_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOjF9.sig";
    private static final long TEST_EXP_EPOCH = 1893456000L;

    private ClientHybridAuthTest() {
    }

    public static void main(String[] args) throws Exception {
        testSecurePinBuffer();
        testReadOnceJsonWriter();
        testHybridAuthLifecycle();
        testProxyPlaintextErrorAndTamperedResponse();
    }

    private static void testSecurePinBuffer() {
        SecurePinBuffer pin = new SecurePinBuffer(6, 8);
        assertTrue(!pin.isReady(), "Empty PIN should not be ready.");
        assertTrue(!pin.appendDigit('a'), "Non-digit must be rejected.");

        char[] digits = {'1', '2', '3', '4', '5', '6', '7'};
        for (char d : digits) {
            assertTrue(pin.appendDigit(d), "Valid digit should append.");
        }
        assertTrue(pin.backspace(), "Backspace should succeed.");
        assertEquals(6, pin.getLength());
        assertTrue(pin.isReady(), "6 digits should satisfy minDigits=6.");

        try (ReadOnceChars otp = pin.consumeAsReadOnceChars()) {
            assertEquals(0, pin.getLength());
            char[] consumed = otp.consume();
            try {
                assertEquals("123456", new String(consumed));
            } finally {
                Arrays.fill(consumed, '\0');
            }
            assertTrue(otp.isConsumed(), "ReadOnceChars must be marked consumed.");
        }
        System.out.println("[PASS] SecurePinBuffer read-once and digit bounds.");
    }

    private static void testReadOnceJsonWriter() {
        char[] rawSecret = "P@ss\"w\\rd123".toCharArray();
        ReadOnceChars secret = new ReadOnceChars(rawSecret);
        Arrays.fill(rawSecret, '\0');

        Map<String, String> pub = new LinkedHashMap<>();
        pub.put(ClientProtocol.FIELD_USERNAME, TEST_USER);
        Map<String, ReadOnceChars> sec = new LinkedHashMap<>();
        sec.put(ClientProtocol.FIELD_PASSWORD_CHARS, secret);

        byte[] jsonBytes = ReadOnceJsonWriter.serializeInnerPayload(
                ClientProtocol.ACTION_AUTH_LOGIN, null, 1765392000000L, "nonce-1", pub, sec);
        assertTrue(secret.isConsumed(), "Secret ReadOnceChars must be consumed during serialization.");

        String parsedJson = new String(jsonBytes, StandardCharsets.UTF_8);
        AesGcmUtil.wipe(jsonBytes);

        Map<String, Object> root = MiniJson.parseObject(parsedJson);
        assertEquals(ClientProtocol.ACTION_AUTH_LOGIN, MiniJson.requireString(root, M2mProtocol.FIELD_ACTION));
        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) root.get(M2mProtocol.FIELD_DATA);
        assertEquals(TEST_USER, MiniJson.requireString(data, ClientProtocol.FIELD_USERNAME));
        assertEquals("P@ss\"w\\rd123", MiniJson.requireString(data, ClientProtocol.FIELD_PASSWORD_CHARS));

        System.out.println("[PASS] ReadOnceJsonWriter escaping and secret consumption.");
    }

    private static void testHybridAuthLifecycle() throws Exception {
        KeyPair coreKeys = RsaCryptoUtil.generateKeyPair();
        int port = findFreePort();

        ExecutorService serverExec = Executors.newSingleThreadExecutor();
        try (ServerSocket ss = new ServerSocket(port)) {
            serverExec.submit(() -> runMockCoreLoop(ss, coreKeys, 3, false, false));
            Thread.sleep(STARTUP_WAIT_MS);

            ClientConfig cfg = new ClientConfig.Builder(coreKeys.getPublic())
                    .proxyHost(LOOPBACK)
                    .proxyPort(port)
                    .build();
            HybridTransportClient transport = new HybridTransportClient(cfg);
            AuthService auth = new AuthService(transport);

            char[] pw = "SecretPass!99".toCharArray();
            ReadOnceChars pwOnce = new ReadOnceChars(pw);
            Arrays.fill(pw, '\0');

            AuthService.MfaChallengeResult challenge = auth.login(TEST_USER, pwOnce);
            assertTrue(pwOnce.isConsumed(), "Password ReadOnceChars should be consumed after login.");
            assertEquals(TEST_CHALLENGE_ID, challenge.getChallengeId());

            char[] otp = "654321".toCharArray();
            ReadOnceChars otpOnce = new ReadOnceChars(otp);
            Arrays.fill(otp, '\0');

            ClientSession session = auth.verifyMfa(challenge.getChallengeId(), otpOnce);
            assertTrue(otpOnce.isConsumed(), "OTP ReadOnceChars should be consumed after verifyMfa.");
            assertTrue(session.isActive(), "Session should be active.");
            assertEquals(TEST_USER, session.getUsername());
            assertEquals(TEST_ROLE, session.getRole());

            ClientResponse logoutResp = auth.logout(session);
            assertTrue(logoutResp != null && logoutResp.isSuccess(), "Logout should succeed.");
            assertTrue(!session.isActive(), "Session must be cleared after logout.");
        } finally {
            serverExec.shutdownNow();
        }
        System.out.println("[PASS] Hybrid AUTH_LOGIN -> AUTH_VERIFY_MFA -> AUTH_LOGOUT lifecycle.");
    }

    private static void testProxyPlaintextErrorAndTamperedResponse() throws Exception {
        KeyPair coreKeys = RsaCryptoUtil.generateKeyPair();
        int port = findFreePort();

        ExecutorService serverExec = Executors.newSingleThreadExecutor();
        try (ServerSocket ss = new ServerSocket(port)) {
            serverExec.submit(() -> runMockCoreLoop(ss, coreKeys, 2, true, true));
            Thread.sleep(STARTUP_WAIT_MS);

            ClientConfig cfg = new ClientConfig.Builder(coreKeys.getPublic())
                    .proxyHost(LOOPBACK)
                    .proxyPort(port)
                    .build();
            HybridTransportClient transport = new HybridTransportClient(cfg);

            // Request 1: Proxy plaintext 429_RATE_LIMIT response
            ClientResponse rateLimited = transport.send(
                    ClientProtocol.ACTION_AUTH_LOGIN,
                    null,
                    new LinkedHashMap<String, String>(),
                    new LinkedHashMap<String, ReadOnceChars>()
            );
            assertTrue(!rateLimited.isSuccess(), "Rate limit response must not be success.");
            assertEquals(M2mProtocol.CODE_RATE_LIMIT, rateLimited.getCode());

            // Request 2: Tampered AES-GCM response tag must throw CryptoException
            boolean threwCrypto = false;
            try {
                transport.send(
                        ClientProtocol.ACTION_AUTH_LOGIN,
                        null,
                        new LinkedHashMap<String, String>(),
                        new LinkedHashMap<String, ReadOnceChars>()
                );
            } catch (CryptoException expected) {
                threwCrypto = true;
            }
            assertTrue(threwCrypto, "Tampered AES-GCM response must throw CryptoException.");
        } finally {
            serverExec.shutdownNow();
        }
        System.out.println("[PASS] Proxy edge error handling and AES-GCM tampering rejection.");
    }

    private static void runMockCoreLoop(
            ServerSocket ss,
            KeyPair coreKeys,
            int requestCount,
            boolean firstAsProxyRateLimit,
            boolean tamperSecondResponse) {
        for (int i = 0; i < requestCount; i++) {
            try (Socket s = ss.accept()) {
                s.setSoTimeout(SOCKET_TIMEOUT_MS);
                byte[] frame = FrameCodec.readFrame(s.getInputStream(), FrameCodec.DEFAULT_MAX_CLIENT_FRAME_BYTES);
                if (frame == null) {
                    return;
                }

                if (firstAsProxyRateLimit && i == 0) {
                    byte[] rateErr = M2mProtocol.buildErrorJsonBytes(
                            M2mProtocol.CODE_RATE_LIMIT, "Too many requests.");
                    FrameCodec.writeFrame(s.getOutputStream(), rateErr, FrameCodec.DEFAULT_MAX_CLIENT_FRAME_BYTES);
                    continue;
                }

                Map<String, Object> outer = MiniJson.parseObject(new String(frame, StandardCharsets.UTF_8));
                byte[] encAesKey = Base64.getDecoder().decode(
                        MiniJson.requireString(outer, ClientProtocol.FIELD_ENCRYPTED_AES_KEY));
                byte[] reqIv = Base64.getDecoder().decode(
                        MiniJson.requireString(outer, ClientProtocol.FIELD_IV));
                byte[] reqCt = Base64.getDecoder().decode(
                        MiniJson.requireString(outer, ClientProtocol.FIELD_CIPHERTEXT));

                byte[] aesKey = RsaCryptoUtil.decryptOaep(coreKeys.getPrivate(), encAesKey);
                byte[] innerBytes = AesGcmUtil.decrypt(aesKey, reqIv, reqCt);
                Map<String, Object> inner = MiniJson.parseObject(new String(innerBytes, StandardCharsets.UTF_8));
                String action = MiniJson.requireString(inner, M2mProtocol.FIELD_ACTION);

                Map<String, Object> respData = new LinkedHashMap<>();
                if (ClientProtocol.ACTION_AUTH_LOGIN.equals(action)) {
                    respData.put(ClientProtocol.FIELD_MFA_CHALLENGE_ID, TEST_CHALLENGE_ID);
                    respData.put(ClientProtocol.FIELD_EXPIRES_IN_SEC, 120L);
                } else if (ClientProtocol.ACTION_AUTH_VERIFY_MFA.equals(action)) {
                    respData.put(ClientProtocol.FIELD_TOKEN, TEST_TOKEN);
                    respData.put(ClientProtocol.FIELD_USERNAME, TEST_USER);
                    respData.put(ClientProtocol.FIELD_ROLE, TEST_ROLE);
                    respData.put(ClientProtocol.FIELD_EXPIRES_AT_EPOCH_SEC, TEST_EXP_EPOCH);
                } else if (ClientProtocol.ACTION_AUTH_LOGOUT.equals(action)) {
                    assertEquals(TEST_TOKEN, MiniJson.requireString(inner, ClientProtocol.FIELD_TOKEN));
                }

                Map<String, Object> respPayload = new LinkedHashMap<>();
                respPayload.put(M2mProtocol.FIELD_STATUS, M2mProtocol.STATUS_OK);
                respPayload.put(M2mProtocol.FIELD_CODE, M2mProtocol.CODE_OK);
                respPayload.put(M2mProtocol.FIELD_MESSAGE, "OK");
                respPayload.put(M2mProtocol.FIELD_TIMESTAMP_MS, System.currentTimeMillis());
                respPayload.put(M2mProtocol.FIELD_DATA, respData);

                byte[] respIv = AesGcmUtil.generateRandomIv();
                byte[] respCt = AesGcmUtil.encrypt(
                        aesKey, respIv, MiniJson.toJson(respPayload).getBytes(StandardCharsets.UTF_8));
                if (tamperSecondResponse && i == 1) {
                    respCt[respCt.length - 1] ^= (byte) 0x01;
                }

                Map<String, Object> respOuter = new LinkedHashMap<>();
                respOuter.put(ClientProtocol.FIELD_PROTOCOL_VERSION, ClientProtocol.PROTOCOL_VERSION);
                respOuter.put(ClientProtocol.FIELD_IV, Base64.getEncoder().encodeToString(respIv));
                respOuter.put(ClientProtocol.FIELD_CIPHERTEXT, Base64.getEncoder().encodeToString(respCt));

                FrameCodec.writeFrame(
                        s.getOutputStream(),
                        MiniJson.toJson(respOuter).getBytes(StandardCharsets.UTF_8),
                        FrameCodec.DEFAULT_MAX_CLIENT_FRAME_BYTES
                );
                AesGcmUtil.wipe(aesKey);
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
    }

    private static int findFreePort() throws IOException {
        try (ServerSocket ss = new ServerSocket(EPHEMERAL_PORT)) {
            return ss.getLocalPort();
        }
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void assertEquals(String expected, String actual) {
        if (!expected.equals(actual)) {
            throw new AssertionError("Expected '" + expected + "' but got '" + actual + "'");
        }
    }

    private static void assertEquals(int expected, int actual) {
        if (expected != actual) {
            throw new AssertionError("Expected " + expected + " but got " + actual);
        }
    }
}
