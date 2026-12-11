package securevault.server;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.sql.Timestamp;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.HmacUtil;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.net.FrameCodec;
import securevault.common.net.M2mProtocol;
import securevault.common.net.M2mRequest;
import securevault.common.net.M2mResponse;
import securevault.common.security.ReadOnceBytes;
import securevault.common.security.ReadOnceChars;
import securevault.common.util.MiniJson;
import securevault.server.db.RevokedTokenStore;
import securevault.server.db.UserAuthStore;
import securevault.server.db.UserRepository;
import securevault.server.domain.RoleName;
import securevault.server.domain.TokenId;
import securevault.server.domain.Username;
import securevault.server.net.CoreRouterHandler;
import securevault.server.security.CoreAuthService;
import securevault.server.security.LoginAttemptTracker;
import securevault.server.security.M2mAuthenticator;
import securevault.server.security.MfaChallengeStore;
import securevault.server.security.MfaDeliveryService;
import securevault.server.security.NonceReplayCache;
import securevault.server.security.PasswordHashUtil;
import securevault.server.security.RbacPolicy;
import securevault.server.security.TokenManager;

/**
 * Unit and socket tests for Day 4 Core authentication, MFA, PBKDF2 hashing,
 * account lockout, token revocation, RBAC, anti-replay, and hybrid RSA+AES envelopes.
 */
public final class CoreAuthAndHybridTest {

    private static final String LOOPBACK = "127.0.0.1";
    private static final String TEST_ACCESS_KEY = "proxy-node-test";
    private static final String TEST_PSK = "0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String TEST_TOKEN_SECRET = "fedcba9876543210fedcba9876543210fedcba9876543210";
    private static final String TEST_CLIENT_IP = "127.0.0.1";

    private CoreAuthAndHybridTest() {
    }

    public static void main(String[] args) throws Exception {
        testPasswordHashAndLockout();
        testRbacPolicy();
        testCoreAuthHybridEndToEnd();
    }

    private static void testPasswordHashAndLockout() throws Exception {
        String salt = PasswordHashUtil.generateSaltBase64();
        char[] rawPw = "StrongVault#2026".toCharArray();
        String hash = PasswordHashUtil.hashPasswordBase64(rawPw, salt);
        Arrays.fill(rawPw, '\0');

        ReadOnceChars good = new ReadOnceChars("StrongVault#2026".toCharArray());
        assertTrue(PasswordHashUtil.verifyPassword(good, hash, salt), "Valid password must verify.");
        assertTrue(good.isConsumed(), "Password ReadOnceChars must be consumed.");

        ReadOnceChars bad = new ReadOnceChars("WrongPass".toCharArray());
        assertTrue(!PasswordHashUtil.verifyPassword(bad, hash, salt), "Wrong password must fail.");

        LoginAttemptTracker tracker = new LoginAttemptTracker(3, 60_000L);
        assertTrue(tracker.recordFailure(1) == null, "1st failure should not lock.");
        assertTrue(tracker.recordFailure(1) == null, "2nd failure should not lock.");
        assertTrue(tracker.recordFailure(1) != null, "3rd failure must trigger lock timestamp.");

        System.out.println("[PASS] PasswordHashUtil (PBKDF2WithHmacSHA256) and LoginAttemptTracker.");
    }

    private static void testRbacPolicy() {
        assertTrue(RbacPolicy.isPublicAction(RbacPolicy.ACTION_AUTH_LOGIN), "AUTH_LOGIN is public.");
        assertTrue(RbacPolicy.isRoleAllowed(RbacPolicy.ACTION_ORDER_CREATE, RoleName.OPERATOR),
                "OPERATOR allowed ORDER_CREATE.");
        assertTrue(!RbacPolicy.isRoleAllowed(RbacPolicy.ACTION_ORDER_DECIDE, RoleName.OPERATOR),
                "OPERATOR denied ORDER_DECIDE.");
        assertTrue(!RbacPolicy.isRoleAllowed(RbacPolicy.ACTION_AUDIT_VERIFY_CHAIN, RoleName.AUTHORIZER),
                "AUTHORIZER denied AUDIT_VERIFY_CHAIN.");
        assertTrue(RbacPolicy.isRoleAllowed(RbacPolicy.ACTION_AUDIT_VERIFY_CHAIN, RoleName.AUDITOR),
                "AUDITOR allowed AUDIT_VERIFY_CHAIN.");
        System.out.println("[PASS] RbacPolicy matrix enforcement.");
    }

    private static void testCoreAuthHybridEndToEnd() throws Exception {
        KeyPair coreKeys = RsaCryptoUtil.generateKeyPair();
        byte[] pskBytes = TEST_PSK.getBytes(StandardCharsets.UTF_8);
        byte[] tokenKeyBytes = TEST_TOKEN_SECRET.getBytes(StandardCharsets.UTF_8);

        InMemoryUserStore userStore = new InMemoryUserStore();
        userStore.seedUser(1, "operator1", RoleName.OPERATOR, "OpPass#2026");
        InMemoryRevokedStore revokedStore = new InMemoryRevokedStore();
        AtomicReference<char[]> lastOtpRef = new AtomicReference<>();

        MfaDeliveryService testDelivery = (username, email, otpChars, ttl) ->
                lastOtpRef.set(otpChars.consume());

        try (TokenManager tokenManager = new TokenManager(new ReadOnceBytes(tokenKeyBytes));
             M2mAuthenticator m2mAuth = new M2mAuthenticator(
                     TEST_ACCESS_KEY, new ReadOnceBytes(pskBytes), new NonceReplayCache())) {

            CoreAuthService authService = new CoreAuthService.Builder()
                    .userStore(userStore)
                    .revokedTokenStore(revokedStore)
                    .tokenManager(tokenManager)
                    .mfaStore(new MfaChallengeStore(120_000L, 3))
                    .mfaDelivery(testDelivery)
                    .attemptTracker(new LoginAttemptTracker(2, 60_000L))
                    .tokenTtlSeconds(300L)
                    .build();

            CoreRouterHandler router = new CoreRouterHandler(
                    coreKeys.getPrivate(), new NonceReplayCache(), authService);

            int port = findFreePort();
            SecureVaultServer server = new SecureVaultServer(LOOPBACK, port, m2mAuth, router);
            ExecutorService exec = Executors.newSingleThreadExecutor();
            exec.submit(() -> {
                try {
                    server.start();
                } catch (IOException ignored) {
                    // Expected shutdown.
                }
            });
            Thread.sleep(150);

            try {
                // 1. AUTH_LOGIN
                Map<String, Object> loginData = new LinkedHashMap<>();
                loginData.put("username", "operator1");
                loginData.put("passwordChars", "OpPass#2026");
                Map<String, Object> loginResp = sendHybridOverM2m(
                        port, pskBytes, coreKeys, RbacPolicy.ACTION_AUTH_LOGIN, null,
                        UUID.randomUUID().toString(), loginData);
                assertEquals(M2mProtocol.CODE_OK, MiniJson.requireString(loginResp, M2mProtocol.FIELD_CODE));
                @SuppressWarnings("unchecked")
                Map<String, Object> loginRespData = (Map<String, Object>) loginResp.get(M2mProtocol.FIELD_DATA);
                String challengeId = MiniJson.requireString(loginRespData, "mfaChallengeId");

                // 2. AUTH_VERIFY_MFA
                char[] otpChars = lastOtpRef.getAndSet(null);
                Map<String, Object> mfaData = new LinkedHashMap<>();
                mfaData.put("mfaChallengeId", challengeId);
                mfaData.put("otpCode", new String(otpChars));
                Arrays.fill(otpChars, '\0');

                String replayNonce = UUID.randomUUID().toString();
                Map<String, Object> mfaResp = sendHybridOverM2m(
                        port, pskBytes, coreKeys, RbacPolicy.ACTION_AUTH_VERIFY_MFA, null,
                        replayNonce, mfaData);
                assertEquals(M2mProtocol.CODE_OK, MiniJson.requireString(mfaResp, M2mProtocol.FIELD_CODE));
                @SuppressWarnings("unchecked")
                Map<String, Object> mfaRespData = (Map<String, Object>) mfaResp.get(M2mProtocol.FIELD_DATA);
                String token = MiniJson.requireString(mfaRespData, "token");
                assertEquals(RoleName.OPERATOR, MiniJson.requireString(mfaRespData, "role"));

                // 3. Replay inner nonce -> 409_REPLAY_DETECTED
                Map<String, Object> replayResp = sendHybridOverM2m(
                        port, pskBytes, coreKeys, RbacPolicy.ACTION_AUTH_VERIFY_MFA, null,
                        replayNonce, mfaData);
                assertEquals("409_REPLAY_DETECTED", MiniJson.requireString(replayResp, M2mProtocol.FIELD_CODE));

                // 4. RBAC violation: OPERATOR calling AUDIT_VERIFY_CHAIN -> 403_FORBIDDEN
                Map<String, Object> rbacResp = sendHybridOverM2m(
                        port, pskBytes, coreKeys, RbacPolicy.ACTION_AUDIT_VERIFY_CHAIN, token,
                        UUID.randomUUID().toString(), new LinkedHashMap<String, Object>());
                assertEquals(CoreAuthService.CODE_FORBIDDEN, MiniJson.requireString(rbacResp, M2mProtocol.FIELD_CODE));

                // 5. AUTH_LOGOUT -> revokes token; subsequent reuse -> 401_UNAUTHORIZED
                Map<String, Object> logoutResp = sendHybridOverM2m(
                        port, pskBytes, coreKeys, RbacPolicy.ACTION_AUTH_LOGOUT, token,
                        UUID.randomUUID().toString(), new LinkedHashMap<String, Object>());
                assertEquals(M2mProtocol.CODE_OK, MiniJson.requireString(logoutResp, M2mProtocol.FIELD_CODE));

                Map<String, Object> postLogoutResp = sendHybridOverM2m(
                        port, pskBytes, coreKeys, RbacPolicy.ACTION_ORDER_CREATE, token,
                        UUID.randomUUID().toString(), new LinkedHashMap<String, Object>());
                assertEquals(CoreAuthService.CODE_UNAUTHORIZED,
                        MiniJson.requireString(postLogoutResp, M2mProtocol.FIELD_CODE));

                // 6. Lockout after 2 wrong passwords
                Map<String, Object> badLogin = new LinkedHashMap<>();
                badLogin.put("username", "operator1");
                badLogin.put("passwordChars", "Wrong1");
                sendHybridOverM2m(port, pskBytes, coreKeys, RbacPolicy.ACTION_AUTH_LOGIN, null,
                        UUID.randomUUID().toString(), badLogin);
                sendHybridOverM2m(port, pskBytes, coreKeys, RbacPolicy.ACTION_AUTH_LOGIN, null,
                        UUID.randomUUID().toString(), badLogin);
                Map<String, Object> lockedResp = sendHybridOverM2m(
                        port, pskBytes, coreKeys, RbacPolicy.ACTION_AUTH_LOGIN, null,
                        UUID.randomUUID().toString(), loginData);
                assertEquals(CoreAuthService.CODE_UNAUTHORIZED,
                        MiniJson.requireString(lockedResp, M2mProtocol.FIELD_CODE));
            } finally {
                server.stop();
                exec.shutdownNow();
            }
        }
        System.out.println("[PASS] CoreRouterHandler end-to-end (Login, MFA, Replay, RBAC, Logout, Lockout).");
    }

    private static Map<String, Object> sendHybridOverM2m(
            int port,
            byte[] pskBytes,
            KeyPair coreKeys,
            String action,
            String token,
            String nonce,
            Map<String, Object> data) throws Exception {
        byte[] aesKey = AesGcmUtil.generateRandomKey();
        byte[] reqIv = AesGcmUtil.generateRandomIv();
        try {
            Map<String, Object> inner = new LinkedHashMap<>();
            inner.put(M2mProtocol.FIELD_ACTION, action);
            inner.put("token", token);
            inner.put(M2mProtocol.FIELD_TIMESTAMP_MS, System.currentTimeMillis());
            inner.put("nonce", nonce);
            inner.put(M2mProtocol.FIELD_DATA, data);

            byte[] ct = AesGcmUtil.encrypt(aesKey, reqIv, MiniJson.toJson(inner).getBytes(StandardCharsets.UTF_8));
            byte[] encAes = RsaCryptoUtil.encryptOaep(coreKeys.getPublic(), aesKey);

            Map<String, Object> outer = new LinkedHashMap<>();
            outer.put("protocolVersion", "1.0");
            outer.put("encryptedAesKey", Base64.getEncoder().encodeToString(encAes));
            outer.put("iv", Base64.getEncoder().encodeToString(reqIv));
            outer.put("ciphertext", Base64.getEncoder().encodeToString(ct));

            String clientB64 = Base64.getEncoder().encodeToString(
                    MiniJson.toJson(outer).getBytes(StandardCharsets.UTF_8));
            long ts = System.currentTimeMillis();
            String m2mNonce = UUID.randomUUID().toString();
            String canonical = M2mProtocol.buildRequestCanonical(
                    TEST_ACCESS_KEY, ts, m2mNonce, TEST_CLIENT_IP, clientB64);
            String hmac = HmacUtil.generateHmacBase64(pskBytes, canonical);
            byte[] m2mReq = new M2mRequest(
                    TEST_ACCESS_KEY, ts, m2mNonce, TEST_CLIENT_IP, clientB64, hmac).toUtf8Bytes();

            byte[] respBytes;
            try (Socket s = new Socket(LOOPBACK, port)) {
                s.setSoTimeout(5_000);
                FrameCodec.writeFrame(s.getOutputStream(), m2mReq, FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
                respBytes = FrameCodec.readFrame(s.getInputStream(), FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
            }
            M2mResponse m2mResp = M2mResponse.fromUtf8Bytes(respBytes);
            assertTrue(HmacUtil.verifyHmacBase64(pskBytes, m2mResp.getSigningData(), m2mResp.getHmac()),
                    "Invalid Core M2M response HMAC.");

            byte[] clientRespOuterBytes = Base64.getDecoder().decode(m2mResp.getResponseFrameBase64());
            Map<String, Object> clientRespOuter = MiniJson.parseObject(
                    new String(clientRespOuterBytes, StandardCharsets.UTF_8));
            byte[] respIv = Base64.getDecoder().decode(MiniJson.requireString(clientRespOuter, "iv"));
            byte[] respCt = Base64.getDecoder().decode(MiniJson.requireString(clientRespOuter, "ciphertext"));
            byte[] plainResp = AesGcmUtil.decrypt(aesKey, respIv, respCt);
            return MiniJson.parseObject(new String(plainResp, StandardCharsets.UTF_8));
        } finally {
            AesGcmUtil.wipe(aesKey);
        }
    }

    private static int findFreePort() throws IOException {
        try (ServerSocket ss = new ServerSocket(0)) {
            return ss.getLocalPort();
        }
    }

    private static void assertTrue(boolean condition, String msg) {
        if (!condition) {
            throw new AssertionError(msg);
        }
    }

    private static void assertEquals(String expected, String actual) {
        if (!expected.equals(actual)) {
            throw new AssertionError("Expected '" + expected + "' but got '" + actual + "'");
        }
    }

    private static final class InMemoryUserStore implements UserAuthStore {
        private final Map<String, UserRepository.UserAuthRecord> byUsername = new ConcurrentHashMap<>();
        private final Map<Integer, Timestamp> locksByUserId = new ConcurrentHashMap<>();

        void seedUser(int userId, String username, String role, String rawPassword) throws Exception {
            String salt = PasswordHashUtil.generateSaltBase64();
            char[] pw = rawPassword.toCharArray();
            String hash = PasswordHashUtil.hashPasswordBase64(pw, salt);
            Arrays.fill(pw, '\0');
            byUsername.put(username, new UserRepository.UserAuthRecord(
                    userId, Username.of(username), "Test", "User",
                    username + "@securevault.local", true, RoleName.of(role),
                    hash, salt, "PUB", null));
        }

        @Override
        public Optional<UserRepository.UserAuthRecord> findByUsername(Username username) {
            UserRepository.UserAuthRecord rec = byUsername.get(username.value());
            if (rec == null) {
                return Optional.empty();
            }
            Timestamp lock = locksByUserId.get(rec.getUserId());
            return Optional.of(new UserRepository.UserAuthRecord(
                    rec.getUserId(), rec.getUsername(), rec.getFirstName(), rec.getLastName(),
                    rec.getEmail(), rec.isActive(), rec.getRole(), rec.getPasswordHash(),
                    rec.getPasswordSalt(), rec.getRsaPublicKeyBase64(), lock));
        }

        @Override
        public void recordSuccessfulLogin(int userId) {
            locksByUserId.remove(userId);
        }

        @Override
        public void lockUserUntil(int userId, Timestamp lockedUntil) {
            locksByUserId.put(userId, lockedUntil);
        }
    }

    private static final class InMemoryRevokedStore implements RevokedTokenStore {
        private final Set<String> revokedJtis = ConcurrentHashMap.newKeySet();

        @Override
        public boolean isTokenRevoked(String rawJti) {
            return revokedJtis.contains(TokenId.of(rawJti).value());
        }

        @Override
        public void revokeToken(TokenId jti, int userId, String reason, long expiresAtEpochSec) {
            revokedJtis.add(jti.value());
        }
    }
}
