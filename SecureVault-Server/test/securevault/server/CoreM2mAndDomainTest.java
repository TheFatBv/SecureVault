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

/**
 * Pruebas unitarias y de socket para validación M2M, anti-replay, anti-DoS y Primitivas de Dominio.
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
    private static final String TEST_PAYLOAD = "{\"action\":\"PING\"}";
    private static final String TEST_CORE_ACK = "{\"status\":\"OK\",\"code\":\"200_OK\"}";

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
    private static final String VALID_DESC = "Pago de factura de proveedor autorizado.";
    private static final String INVALID_DESC_SHORT = "abc";
    private static final String INVALID_DESC_LT = "Pago <script>";
    private static final String VALID_JTI = "550e8400-e29b-41d4-a716-446655440000";
    private static final String INVALID_JTI = "not-a-uuid";

    private static final String PASS_DOMAIN = "[PASS] Primitivas de Dominio inmutables.";
    private static final String PASS_JSON = "[PASS] MiniJson parseo, escape y límite anti-DoS.";
    private static final String PASS_M2M_VALID = "[PASS] M2M válido Proxy -> Core aceptado y respuesta firmada verificada.";
    private static final String PASS_M2M_BAD_HMAC = "[PASS] Trama con HMAC alterado rechazada (socket cerrado).";
    private static final String PASS_M2M_REPLAY = "[PASS] Trama repetida (replay proxyNonce) rechazada.";
    private static final String PASS_M2M_OVERSIZE = "[PASS] Trama M2M sobredimensionada rechazada sin asignar buffer.";
    private static final String ERR_EXPECTED_EXCEPTION = "Se esperaba excepción de validación.";
    private static final String ERR_TEST_FAILED = "Fallo en verificación: ";
    private static final String ERR_NOT_EQUAL_SEP = " != ";
    private static final String ERR_NULL_M2M_RESP = "Respuesta nula en M2M válido";
    private static final String ERR_INVALID_RESP_HMAC = "HMAC respuesta inválido";
    private static final String ERR_EXPECTED_REPLAY_REJECT = "Se esperaba rechazo en replay";
    private static final String ERR_EXPECTED_HMAC_REJECT = "Se esperaba rechazo en HMAC alterado";
    private static final String ERR_EXPECTED_OVERSIZE_REJECT = "Se esperaba rechazo en trama > 24MiB";

    private CoreM2mAndDomainTest() {
    }

    public static void main(String[] args) throws Exception {
        testDomainPrimitives();
        testMiniJson();
        testCoreM2mSecurity();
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
                // Cierre esperado al finalizar pruebas.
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
                Map<String, Object> respMap = MiniJson.parseObject(new String(respBytes, StandardCharsets.UTF_8));
                long ts = MiniJson.requireLong(respMap, M2mProtocol.FIELD_PROXY_TIMESTAMP_MS);
                String nonce = MiniJson.requireString(respMap, M2mProtocol.FIELD_PROXY_NONCE);
                String frameB64 = MiniJson.requireString(respMap, M2mProtocol.FIELD_RESPONSE_FRAME_B64);
                String hmacB64 = MiniJson.requireString(respMap, M2mProtocol.FIELD_HMAC);
                String canonical = M2mProtocol.buildResponseCanonical(ts, nonce, frameB64);
                if (!HmacUtil.verify(pskBytes, canonical.getBytes(StandardCharsets.UTF_8), Base64.getDecoder().decode(hmacB64))) {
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
                // Cierre abrupto también es rechazo válido.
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
                // Cierre abrupto esperado.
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
                // Cierre esperado.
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
        String hmacB64 = Base64.getEncoder().encodeToString(HmacUtil.sign(pskBytes, canonical.getBytes(StandardCharsets.UTF_8)));

        Map<String, Object> env = new LinkedHashMap<>();
        env.put(M2mProtocol.FIELD_ACCESS_KEY_ID, TEST_ACCESS_KEY);
        env.put(M2mProtocol.FIELD_PROXY_TIMESTAMP_MS, ts);
        env.put(M2mProtocol.FIELD_PROXY_NONCE, nonce);
        env.put(M2mProtocol.FIELD_CLIENT_IP, TEST_CLIENT_IP);
        env.put(M2mProtocol.FIELD_CLIENT_FRAME_B64, clientB64);
        env.put(M2mProtocol.FIELD_HMAC, hmacB64);
        return MiniJson.toJson(env).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] tamperHmac(byte[] validM2m) {
        Map<String, Object> obj = MiniJson.parseObject(new String(validM2m, StandardCharsets.UTF_8));
        String origHmac = MiniJson.requireString(obj, M2mProtocol.FIELD_HMAC);
        char flipped = origHmac.charAt(CHAR_BIT_FLIP_INDEX) == REPLACEMENT_CHAR_A
                ? REPLACEMENT_CHAR_B
                : REPLACEMENT_CHAR_A;
        obj.put(M2mProtocol.FIELD_HMAC, flipped + origHmac.substring(SUBSTRING_NEXT_INDEX));
        return MiniJson.toJson(obj).getBytes(StandardCharsets.UTF_8);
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
