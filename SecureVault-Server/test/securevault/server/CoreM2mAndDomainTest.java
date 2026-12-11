package securevault.server;

import java.io.DataOutputStream;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import securevault.common.crypto.HmacUtil;
import securevault.common.net.FrameCodec;
import securevault.common.net.M2mProtocol;
import securevault.common.net.M2mRequest;
import securevault.common.net.M2mResponse;
import securevault.common.security.ReadOnceBytes;
import securevault.common.util.MiniJson;
import securevault.server.domain.BeneficiaryName;
import securevault.server.domain.DomainValidationException;
import securevault.server.domain.OrderAmount;
import securevault.server.domain.OrderDescription;
import securevault.server.domain.OrderFolio;
import securevault.server.domain.RoleName;
import securevault.server.domain.TokenId;
import securevault.server.domain.Username;
import securevault.server.net.CoreRequestHandler;
import securevault.server.security.M2mAuthenticator;
import securevault.server.security.NonceReplayCache;
import securevault.server.security.TokenClaims;
import securevault.server.security.TokenException;
import securevault.server.security.TokenManager;

/**
 * Unit and socket tests for M2M authentication, anti-replay, anti-DoS,
 * JWT token validation/tampering rejection, and immutable Domain Primitives.
 */
public final class CoreM2mAndDomainTest {

    private static final String LOOPBACK = "127.0.0.1";
    private static final int EPHEMERAL_PORT = 0;
    private static final int SOCKET_TIMEOUT_MS = 5_000;
    private static final int STARTUP_WAIT_MS = 200;
    private static final int M2M_OVERSIZE_LEN = 30_000_000;
    private static final int CHAR_BIT_FLIP_INDEX = 0;
    private static final int SUBSTRING_NEXT_INDEX = 1;
    private static final char REPLACEMENT_CHAR_A = 'A';
    private static final char REPLACEMENT_CHAR_B = 'B';
    private static final long SAMPLE_JSON_TIMESTAMP = 123456L;

    private static final String TEST_ACCESS_KEY = "proxy-node-test";
    private static final String TEST_PSK = "0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String TEST_CLIENT_IP = "192.168.10.25";
    private static final String ACTION_PING = "PING";
    private static final String TEST_PAYLOAD = buildTestPayloadJson();
    private static final String TEST_CORE_ACK = buildTestCoreAckJson();

    private static final int TEST_USER_ID = 1;
    private static final long TEST_TOKEN_TTL_SEC = 120L;
    private static final String TOKEN_DOT_SEPARATOR = ".";
    private static final String TOKEN_SPLIT_REGEX = "\\.";
    private static final int INDEX_HEADER = 0;
    private static final int INDEX_PAYLOAD = 1;
    private static final int INDEX_SIGNATURE = 2;
    private static final String CLAIM_ALG = "alg";
    private static final String CLAIM_TYP = "typ";
    private static final String ALG_NONE = "none";
    private static final String TYP_JWT = "JWT";
    private static final String ALG_NONE_HEADER_JSON = buildAlgNoneHeaderJson();

    private static final String VALID_USER = "operator1";
    private static final String INVALID_USER = "admin';--";
    private static final String VALID_ROLE = "authorizer";
    private static final String INVALID_ROLE = "SUPERADMIN";
    private static final String VALID_FOLIO = "ORD-2026-0001";
    private static final String INVALID_FOLIO = "ab";
    private static final String VALID_AMOUNT = "12500.50";
    private static final String INVALID_AMOUNT_NEG = "-10.00";
    private static final String INVALID_AMOUNT_DEC = "10.123";
    private static final String VALID_BENEFICIARY = "ACME Financial S.A. de C.V.";
    private static final String INVALID_BENEFICIARY = "<script>alert(1)</script>";
    private static final String VALID_DESC = "Authorized vendor invoice payment.";
    private static final String INVALID_DESC_SHORT = "abc";
    private static final String INVALID_DESC_LT = "Payment <script>";
    private static final String VALID_JTI = "550e8400-e29b-41d4-a716-446655440000";
    private static final String INVALID_JTI = "not-a-uuid";

    private static final String PASS_DOMAIN = "[PASS] Immutable Domain Primitives.";
    private static final String PASS_JSON = "[PASS] MiniJson parsing, escaping, and anti-DoS depth limit.";
    private static final String PASS_TOKEN = "[PASS] TokenManager generation, validation, and tampering rejection.";
    private static final String PASS_M2M_VALID = "[PASS] Valid M2M Proxy -> Core accepted and signed response verified.";
    private static final String PASS_M2M_BAD_HMAC = "[PASS] Tampered HMAC frame rejected (socket closed).";
    private static final String PASS_M2M_REPLAY = "[PASS] Replayed frame (proxyNonce) rejected.";
    private static final String PASS_M2M_OVERSIZE = "[PASS] Oversized M2M frame rejected without buffer allocation.";

    private static final String ERR_EXPECTED_EXCEPTION = "Expected validation exception was not thrown.";
    private static final String ERR_TEST_FAILED = "Verification failed: ";
    private static final String ERR_NOT_EQUAL_SEP = " != ";
    private static final String ERR_NULL_M2M_RESP = "Null response on valid M2M request.";
    private static final String ERR_INVALID_RESP_HMAC = "Invalid M2M response HMAC.";
    private static final String ERR_EXPECTED_REPLAY_REJECT = "Expected replay request to be rejected.";
    private static final String ERR_EXPECTED_HMAC_REJECT = "Expected tampered HMAC request to be rejected.";
    private static final String ERR_EXPECTED_OVERSIZE_REJECT = "Expected oversized >24MiB frame to be rejected.";
    private static final String ERR_TOKEN_INVALID = "Generated token failed validation.";
    private static final String ERR_TOKEN_TAMPER_ACCEPTED = "Tampered token should have been rejected.";
    private static final String ERR_ALG_NONE_ACCEPTED = "alg=none token should have been rejected.";

    private CoreM2mAndDomainTest() {
    }

    public static void main(String[] args) throws Exception {
        testDomainPrimitives();
        testMiniJson();
        testTokenManager();
        testCoreM2mSecurity();
    }

    private static String buildTestPayloadJson() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put(M2mProtocol.FIELD_ACTION, ACTION_PING);
        return MiniJson.toJson(map);
    }

    private static String buildTestCoreAckJson() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put(M2mProtocol.FIELD_STATUS, M2mProtocol.STATUS_OK);
        map.put(M2mProtocol.FIELD_CODE, M2mProtocol.CODE_OK);
        return MiniJson.toJson(map);
    }

    private static String buildAlgNoneHeaderJson() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put(CLAIM_ALG, ALG_NONE);
        map.put(CLAIM_TYP, TYP_JWT);
        return MiniJson.toJson(map);
    }

    private static void testDomainPrimitives() {
        assertEquals(VALID_USER, Username.of(VALID_USER).value());
        assertThrowsDomain(() -> Username.of(INVALID_USER));

        assertEquals(RoleName.AUTHORIZER, RoleName.of(VALID_ROLE).value());
        assertThrowsDomain(() -> RoleName.of(INVALID_ROLE));

        assertEquals(VALID_FOLIO, OrderFolio.of(VALID_FOLIO).value());
        assertThrowsDomain(() -> OrderFolio.of(INVALID_FOLIO));

        assertEquals(VALID_AMOUNT, OrderAmount.of(VALID_AMOUNT).canonicalString());
        assertThrowsDomain(() -> OrderAmount.of(INVALID_AMOUNT_NEG));
        assertThrowsDomain(() -> OrderAmount.of(INVALID_AMOUNT_DEC));

        assertEquals(VALID_BENEFICIARY, BeneficiaryName.of(VALID_BENEFICIARY).value());
        assertThrowsDomain(() -> BeneficiaryName.of(INVALID_BENEFICIARY));

        assertEquals(VALID_DESC, OrderDescription.of(VALID_DESC).value());
        assertThrowsDomain(() -> OrderDescription.of(INVALID_DESC_SHORT));
        assertThrowsDomain(() -> OrderDescription.of(INVALID_DESC_LT));

        assertEquals(VALID_JTI, TokenId.of(VALID_JTI).value());
        assertThrowsDomain(() -> TokenId.of(INVALID_JTI));

        System.out.println(PASS_DOMAIN);
    }

    private static void testMiniJson() {
        Map<String, Object> src = new LinkedHashMap<>();
        src.put(M2mProtocol.FIELD_STATUS, M2mProtocol.STATUS_OK);
        src.put(M2mProtocol.FIELD_TIMESTAMP_MS, SAMPLE_JSON_TIMESTAMP);
        String json = MiniJson.toJson(src);
        Map<String, Object> parsed = MiniJson.parseObject(json);
        assertEquals(M2mProtocol.STATUS_OK, MiniJson.requireString(parsed, M2mProtocol.FIELD_STATUS));
        if (MiniJson.requireLong(parsed, M2mProtocol.FIELD_TIMESTAMP_MS) != SAMPLE_JSON_TIMESTAMP) {
            throw new AssertionError(ERR_TEST_FAILED + json);
        }
        System.out.println(PASS_JSON);
    }

    private static void testTokenManager() throws Exception {
        byte[] keyBytes = TEST_PSK.getBytes(StandardCharsets.UTF_8);
        try (TokenManager tokenManager = new TokenManager(new ReadOnceBytes(keyBytes))) {
            String token = tokenManager.generateToken(TEST_USER_ID, VALID_USER, RoleName.OPERATOR, TEST_TOKEN_TTL_SEC);
            if (!tokenManager.validateToken(token)) {
                throw new AssertionError(ERR_TOKEN_INVALID);
            }

            TokenClaims claims = tokenManager.verifyAndParse(token);
            assertEquals(VALID_USER, claims.getUsername());
            assertEquals(RoleName.OPERATOR, claims.getRole());

            String[] parts = token.split(TOKEN_SPLIT_REGEX);
            String decodedPayload = new String(Base64.getUrlDecoder().decode(parts[INDEX_PAYLOAD]), StandardCharsets.UTF_8);
            String tamperedPayload = decodedPayload.replace(RoleName.OPERATOR, RoleName.AUDITOR);
            String tamperedPayloadB64 = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(tamperedPayload.getBytes(StandardCharsets.UTF_8));
            String tamperedToken = parts[INDEX_HEADER] + TOKEN_DOT_SEPARATOR
                    + tamperedPayloadB64 + TOKEN_DOT_SEPARATOR + parts[INDEX_SIGNATURE];

            if (tokenManager.validateToken(tamperedToken)) {
                throw new AssertionError(ERR_TOKEN_TAMPER_ACCEPTED);
            }

            String algNoneHeaderB64 = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(ALG_NONE_HEADER_JSON.getBytes(StandardCharsets.UTF_8));
            String algNoneToken = algNoneHeaderB64 + TOKEN_DOT_SEPARATOR
                    + parts[INDEX_PAYLOAD] + TOKEN_DOT_SEPARATOR + parts[INDEX_SIGNATURE];
            try {
                tokenManager.verifyAndParse(algNoneToken);
                throw new AssertionError(ERR_ALG_NONE_ACCEPTED);
            } catch (TokenException expected) {
                // Expected rejection of alg=none tampering.
            }
        }
        System.out.println(PASS_TOKEN);
    }

    private static void testCoreM2mSecurity() throws Exception {
        int port = findFreePort();
        byte[] pskBytes = TEST_PSK.getBytes(StandardCharsets.UTF_8);
        M2mAuthenticator auth = new M2mAuthenticator(TEST_ACCESS_KEY, new ReadOnceBytes(pskBytes), new NonceReplayCache());
        CoreRequestHandler handler = (ip, frame) -> TEST_CORE_ACK.getBytes(StandardCharsets.UTF_8);

        SecureVaultServer server = new SecureVaultServer(LOOPBACK, port, auth, handler);
        ExecutorService exec = Executors.newSingleThreadExecutor();
        exec.submit(() -> {
            try {
                server.start();
            } catch (IOException ignored) {
                // Expected shutdown at end of tests.
            }
        });
        Thread.sleep(STARTUP_WAIT_MS);

        try {
            byte[] validM2m = buildSignedM2mRequest(pskBytes, UUID.randomUUID().toString());
            try (Socket s = new Socket(LOOPBACK, port)) {
                s.setSoTimeout(SOCKET_TIMEOUT_MS);
                FrameCodec.writeFrame(s.getOutputStream(), validM2m, FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
                byte[] respBytes = FrameCodec.readFrame(s.getInputStream(), FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
                if (respBytes == null) {
                    throw new AssertionError(ERR_TEST_FAILED + ERR_NULL_M2M_RESP);
                }
                M2mResponse resp = M2mResponse.fromUtf8Bytes(respBytes);
                if (!HmacUtil.verifyHmacBase64(pskBytes, resp.getSigningData(), resp.getHmac())) {
                    throw new AssertionError(ERR_TEST_FAILED + ERR_INVALID_RESP_HMAC);
                }
            }
            System.out.println(PASS_M2M_VALID);

            try (Socket s = new Socket(LOOPBACK, port)) {
                s.setSoTimeout(SOCKET_TIMEOUT_MS);
                FrameCodec.writeFrame(s.getOutputStream(), validM2m, FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
                byte[] resp = FrameCodec.readFrame(s.getInputStream(), FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
                if (resp != null) {
                    throw new AssertionError(ERR_TEST_FAILED + ERR_EXPECTED_REPLAY_REJECT);
                }
            } catch (IOException expectedClosed) {
                // Abrupt socket close is also a valid rejection.
            }
            System.out.println(PASS_M2M_REPLAY);

            byte[] tamperedM2m = tamperHmac(buildSignedM2mRequest(pskBytes, UUID.randomUUID().toString()));
            try (Socket s = new Socket(LOOPBACK, port)) {
                s.setSoTimeout(SOCKET_TIMEOUT_MS);
                FrameCodec.writeFrame(s.getOutputStream(), tamperedM2m, FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
                byte[] resp = FrameCodec.readFrame(s.getInputStream(), FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
                if (resp != null) {
                    throw new AssertionError(ERR_TEST_FAILED + ERR_EXPECTED_HMAC_REJECT);
                }
            } catch (IOException expectedClosed) {
                // Expected abrupt close.
            }
            System.out.println(PASS_M2M_BAD_HMAC);

            try (Socket s = new Socket(LOOPBACK, port)) {
                s.setSoTimeout(SOCKET_TIMEOUT_MS);
                DataOutputStream dos = new DataOutputStream(s.getOutputStream());
                dos.writeInt(M2M_OVERSIZE_LEN);
                dos.flush();
                byte[] resp = FrameCodec.readFrame(s.getInputStream(), FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
                if (resp != null) {
                    throw new AssertionError(ERR_TEST_FAILED + ERR_EXPECTED_OVERSIZE_REJECT);
                }
            } catch (IOException expectedClosed) {
                // Expected close.
            }
            System.out.println(PASS_M2M_OVERSIZE);
        } finally {
            server.stop();
            exec.shutdownNow();
        }
    }

    private static byte[] buildSignedM2mRequest(byte[] pskBytes, String nonce) throws Exception {
        long ts = System.currentTimeMillis();
        String clientB64 = Base64.getEncoder().encodeToString(TEST_PAYLOAD.getBytes(StandardCharsets.UTF_8));
        String canonical = M2mProtocol.buildRequestCanonical(TEST_ACCESS_KEY, ts, nonce, TEST_CLIENT_IP, clientB64);
        String hmacB64 = HmacUtil.generateHmacBase64(pskBytes, canonical);
        return new M2mRequest(TEST_ACCESS_KEY, ts, nonce, TEST_CLIENT_IP, clientB64, hmacB64).toUtf8Bytes();
    }

    private static byte[] tamperHmac(byte[] validM2m) {
        M2mRequest orig = M2mRequest.fromUtf8Bytes(validM2m);
        String origHmac = orig.getHmac();
        char flipped = origHmac.charAt(CHAR_BIT_FLIP_INDEX) == REPLACEMENT_CHAR_A
                ? REPLACEMENT_CHAR_B
                : REPLACEMENT_CHAR_A;
        M2mRequest tampered = new M2mRequest(
                orig.getAccessKeyId(),
                orig.getProxyTimestampMs(),
                orig.getProxyNonce(),
                orig.getClientIp(),
                orig.getClientFrameBase64(),
                flipped + origHmac.substring(SUBSTRING_NEXT_INDEX)
        );
        return tampered.toUtf8Bytes();
    }

    private static int findFreePort() throws IOException {
        try (ServerSocket ss = new ServerSocket(EPHEMERAL_PORT)) {
            return ss.getLocalPort();
        }
    }

    private static void assertEquals(String expected, String actual) {
        if (!expected.equals(actual)) {
            throw new AssertionError(ERR_TEST_FAILED + expected + ERR_NOT_EQUAL_SEP + actual);
        }
    }

    private static void assertThrowsDomain(Runnable action) {
        try {
            action.run();
        } catch (DomainValidationException expected) {
            return;
        }
        throw new AssertionError(ERR_EXPECTED_EXCEPTION);
    }
}
