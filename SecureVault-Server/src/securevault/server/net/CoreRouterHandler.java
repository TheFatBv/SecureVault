package securevault.server.net;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.net.M2mProtocol;
import securevault.common.security.ReadOnceChars;
import securevault.common.util.MiniJson;
import securevault.server.domain.Username;
import securevault.server.security.CoreAuthService;
import securevault.server.security.MfaChallengeStore;
import securevault.server.security.NonceReplayCache;
import securevault.server.security.RbacPolicy;
import securevault.server.security.TokenClaims;
import securevault.server.service.AuditActionDispatcher;
import securevault.server.service.AuditEventHook;
import securevault.server.service.AuditService;
import securevault.server.service.OrderActionDispatcher;

/**
 * Core hybrid-envelope router implementing {@link CoreRequestHandler}.
 * Decrypts client RSA-OAEP + AES-256-GCM frames, checks anti-replay, enforces RBAC/tokens,
 * dispatches Day 4 authentication actions, and encrypts responses with the ephemeral AES key.
 */
public final class CoreRouterHandler implements CoreRequestHandler {

    private static final String PROTOCOL_VERSION = "1.0";
    private static final String FIELD_PROTOCOL_VERSION = "protocolVersion";
    private static final String FIELD_ENCRYPTED_AES_KEY = "encryptedAesKey";
    private static final String FIELD_IV = "iv";
    private static final String FIELD_CIPHERTEXT = "ciphertext";
    private static final String FIELD_TOKEN = "token";
    private static final String FIELD_NONCE = "nonce";

    private static final String FIELD_USERNAME = "username";
    private static final String FIELD_PASSWORD_CHARS = "passwordChars";
    private static final String FIELD_MFA_CHALLENGE_ID = "mfaChallengeId";
    private static final String FIELD_OTP_CODE = "otpCode";

    private static final String CODE_REPLAY_DETECTED = "409_REPLAY_DETECTED";
    private static final long MAX_CLIENT_CLOCK_SKEW_MS = 60_000L;
    private static final long CLIENT_NONCE_TTL_MS = 120_000L;
    private static final char WIPE_CHAR = '\0';

    private static final String MSG_INVALID_ENVELOPE = "Invalid encrypted request.";
    private static final String MSG_BAD_REQUEST = "Malformed request or domain validation error.";
    private static final String MSG_REPLAY = "Replay detected or timestamp outside allowed window.";
    private static final String MSG_ACTION_NOT_READY = "Action is not implemented in this build.";
    private static final String MSG_INTERNAL_ERROR = "Internal server error.";

    private final PrivateKey corePrivateKey;
    private final NonceReplayCache clientNonceCache;
    private final CoreAuthService authService;
    private final OrderActionDispatcher orderDispatcher;
    private final AuditActionDispatcher auditDispatcher;
    private final AuditEventHook auditHook;

    public CoreRouterHandler(
            PrivateKey corePrivateKey,
            NonceReplayCache clientNonceCache,
            CoreAuthService authService) {
        this(corePrivateKey, clientNonceCache, authService, null, null, AuditEventHook.NO_OP);
    }

    public CoreRouterHandler(
            PrivateKey corePrivateKey,
            NonceReplayCache clientNonceCache,
            CoreAuthService authService,
            OrderActionDispatcher orderDispatcher) {
        this(corePrivateKey, clientNonceCache, authService, orderDispatcher, null, AuditEventHook.NO_OP);
    }

    public CoreRouterHandler(
            PrivateKey corePrivateKey,
            NonceReplayCache clientNonceCache,
            CoreAuthService authService,
            OrderActionDispatcher orderDispatcher,
            AuditActionDispatcher auditDispatcher,
            AuditEventHook auditHook) {
        this.corePrivateKey = corePrivateKey;
        this.clientNonceCache = clientNonceCache;
        this.authService = authService;
        this.orderDispatcher = orderDispatcher;
        this.auditDispatcher = auditDispatcher;
        this.auditHook = auditHook == null ? AuditEventHook.NO_OP : auditHook;
    }

    @Override
    public byte[] handle(String clientIp, byte[] clientFrameBytes) {
        byte[] aesKey = null;
        byte[] innerPlaintext = null;
        try {
            Map<String, Object> outer = MiniJson.parseObject(
                    new String(clientFrameBytes, StandardCharsets.UTF_8));
            String version = MiniJson.requireString(outer, FIELD_PROTOCOL_VERSION);
            if (!PROTOCOL_VERSION.equals(version)) {
                return M2mProtocol.buildErrorJsonBytes(M2mProtocol.CODE_BAD_REQUEST, MSG_INVALID_ENVELOPE);
            }

            byte[] encryptedAesKey = Base64.getDecoder().decode(
                    MiniJson.requireString(outer, FIELD_ENCRYPTED_AES_KEY));
            byte[] reqIv = Base64.getDecoder().decode(MiniJson.requireString(outer, FIELD_IV));
            byte[] reqCiphertext = Base64.getDecoder().decode(MiniJson.requireString(outer, FIELD_CIPHERTEXT));

            aesKey = RsaCryptoUtil.decryptOaep(corePrivateKey, encryptedAesKey);
            innerPlaintext = AesGcmUtil.decrypt(aesKey, reqIv, reqCiphertext);

            Map<String, Object> inner = MiniJson.parseObject(
                    new String(innerPlaintext, StandardCharsets.UTF_8));
            AesGcmUtil.wipe(innerPlaintext);
            innerPlaintext = null;

            return processInnerRequest(clientIp, aesKey, inner);
        } catch (IllegalArgumentException | CryptoException ex) {
            if (aesKey != null) {
                return safeEncryptedError(aesKey, M2mProtocol.CODE_BAD_REQUEST, MSG_BAD_REQUEST);
            }
            return M2mProtocol.buildErrorJsonBytes(M2mProtocol.CODE_BAD_REQUEST, MSG_INVALID_ENVELOPE);
        } catch (Exception ex) {
            if (aesKey != null) {
                return safeEncryptedError(aesKey, M2mProtocol.CODE_INTERNAL_ERROR, MSG_INTERNAL_ERROR);
            }
            return M2mProtocol.buildErrorJsonBytes(M2mProtocol.CODE_INTERNAL_ERROR, MSG_INTERNAL_ERROR);
        } finally {
            AesGcmUtil.wipe(innerPlaintext);
            AesGcmUtil.wipe(aesKey);
        }
    }

    private byte[] processInnerRequest(String clientIp, byte[] aesKey, Map<String, Object> inner)
            throws Exception {
        String action = MiniJson.requireString(inner, M2mProtocol.FIELD_ACTION);
        long timestampMs = MiniJson.requireLong(inner, M2mProtocol.FIELD_TIMESTAMP_MS);
        String nonce = MiniJson.requireString(inner, FIELD_NONCE);

        if (Math.abs(System.currentTimeMillis() - timestampMs) > MAX_CLIENT_CLOCK_SKEW_MS
                || !clientNonceCache.registerIfFresh(nonce, CLIENT_NONCE_TTL_MS)) {
            return encryptResponse(aesKey, M2mProtocol.STATUS_ERROR, CODE_REPLAY_DETECTED,
                    MSG_REPLAY, Collections.<String, Object>emptyMap());
        }

        if (!RbacPolicy.isKnownAction(action)) {
            return encryptResponse(aesKey, M2mProtocol.STATUS_ERROR, M2mProtocol.CODE_BAD_REQUEST,
                    MSG_BAD_REQUEST, Collections.<String, Object>emptyMap());
        }

        TokenClaims claims = null;
        if (!RbacPolicy.isPublicAction(action)) {
            Object rawToken = inner.get(FIELD_TOKEN);
            String token = rawToken instanceof String ? (String) rawToken : null;
            try {
                claims = authService.authenticateAndAuthorize(action, token);
            } catch (CoreAuthService.CoreAuthException authEx) {
                auditHook.recordEvent(
                        AuditService.EVENT_TOKEN_INVALID,
                        null,
                        AuditEventHook.RESULT_ALERT,
                        clientIp,
                        "Auth/RBAC rejected action=" + action + " code=" + authEx.getErrorCode(),
                        null
                );
                return encryptResponse(aesKey, M2mProtocol.STATUS_ERROR, authEx.getErrorCode(),
                        authEx.getMessage(), Collections.<String, Object>emptyMap());
            }
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> data = inner.get(M2mProtocol.FIELD_DATA) instanceof Map
                ? (Map<String, Object>) inner.get(M2mProtocol.FIELD_DATA)
                : Collections.<String, Object>emptyMap();

        if (orderDispatcher != null && orderDispatcher.supports(action)) {
            Map<String, Object> orderResp = orderDispatcher.dispatch(
                    action, claims, clientIp, nonce, timestampMs, data
            );
            return encryptDispatchedMap(aesKey, orderResp);
        }

        if (auditDispatcher != null && auditDispatcher.supports(action)) {
            Map<String, Object> auditResp = auditDispatcher.dispatch(action, claims, clientIp, data);
            return encryptDispatchedMap(aesKey, auditResp);
        }

        try {
            Map<String, Object> respData = dispatchAction(action, claims, clientIp, data);
            return encryptResponse(aesKey, M2mProtocol.STATUS_OK, M2mProtocol.CODE_OK,
                    "OK", respData);
        } catch (CoreAuthService.CoreAuthException authEx) {
            Integer evtUserId = authEx.getUserId() != null
                    ? authEx.getUserId()
                    : (claims == null ? null : claims.getUserId());
            String evtCode = RbacPolicy.ACTION_AUTH_VERIFY_MFA.equals(action)
                    ? AuditEventHook.EVENT_MFA_FAILED
                    : AuditService.EVENT_LOGIN_FAILED;
            auditHook.recordEvent(
                    evtCode,
                    evtUserId,
                    AuditEventHook.RESULT_DENIED,
                    clientIp,
                    "Authentication failure on action=" + action,
                    null
            );
            if (authEx.isAccountLocked()) {
                auditHook.recordEvent(
                        AuditEventHook.EVENT_ACCOUNT_LOCKED,
                        evtUserId,
                        AuditEventHook.RESULT_ALERT,
                        clientIp,
                        "Account temporarily locked after repeated failed login attempts.",
                        null
                );
            }
            return encryptResponse(aesKey, M2mProtocol.STATUS_ERROR, authEx.getErrorCode(),
                    authEx.getMessage(), Collections.<String, Object>emptyMap());
        } catch (IllegalArgumentException ex) {
            return encryptResponse(aesKey, M2mProtocol.STATUS_ERROR, M2mProtocol.CODE_BAD_REQUEST,
                    MSG_BAD_REQUEST, Collections.<String, Object>emptyMap());
        }
    }

    @SuppressWarnings("unchecked")
    private static byte[] encryptDispatchedMap(byte[] aesKey, Map<String, Object> dispatched)
            throws CryptoException {
        String respStatus = String.valueOf(dispatched.get(M2mProtocol.FIELD_STATUS));
        String respCode = String.valueOf(dispatched.get(M2mProtocol.FIELD_CODE));
        String respMsg = String.valueOf(dispatched.get(M2mProtocol.FIELD_MESSAGE));
        Map<String, Object> respData = dispatched.get(M2mProtocol.FIELD_DATA) instanceof Map
                ? (Map<String, Object>) dispatched.get(M2mProtocol.FIELD_DATA)
                : Collections.<String, Object>emptyMap();
        return encryptResponse(aesKey, respStatus, respCode, respMsg, respData);
    }

    private Map<String, Object> dispatchAction(
            String action,
            TokenClaims claims,
            String clientIp,
            Map<String, Object> data) throws Exception {
        if (RbacPolicy.ACTION_AUTH_LOGIN.equals(action)) {
            Username username = Username.of(MiniJson.requireString(data, FIELD_USERNAME));
            ReadOnceChars password = extractSecretChars(data, FIELD_PASSWORD_CHARS);
            CoreAuthService.LoginOutcome outcome = authService.loginWithOutcome(username, password);
            auditHook.recordEvent(
                    AuditService.EVENT_MFA_SENT,
                    outcome.getUserId(),
                    AuditEventHook.RESULT_SUCCESS,
                    clientIp,
                    "MFA OTP issued for username=" + username.value(),
                    null
            );
            return outcome.getResponseData();
        }
        if (RbacPolicy.ACTION_AUTH_VERIFY_MFA.equals(action)) {
            String challengeId = MiniJson.requireString(data, FIELD_MFA_CHALLENGE_ID);
            ReadOnceChars otpCode = extractSecretChars(data, FIELD_OTP_CODE);
            CoreAuthService.MfaOutcome outcome = authService.verifyMfaWithOutcome(challengeId, otpCode);
            Map<String, Object> res = outcome.getResponseData();
            auditHook.recordEvent(
                    AuditService.EVENT_LOGIN_SUCCESS,
                    outcome.getUserId(),
                    AuditEventHook.RESULT_SUCCESS,
                    clientIp,
                    "User authenticated via MFA: username=" + res.get("username"),
                    null
            );
            return res;
        }
        if (RbacPolicy.ACTION_AUTH_LOGOUT.equals(action)) {
            authService.logout(claims);
            auditHook.recordEvent(
                    AuditService.EVENT_LOGOUT,
                    claims.getUserId(),
                    AuditEventHook.RESULT_SUCCESS,
                    clientIp,
                    "Session closed and token revoked for username=" + claims.getUsername(),
                    null
            );
            return Collections.<String, Object>emptyMap();
        }
        if (RbacPolicy.ACTION_AUTH_REQUEST_STEP_UP_MFA.equals(action)) {
            String destinationEmail = authService.findUserEmail(claims.getUserId());
            MfaChallengeStore.IssuedChallenge ch = authService.issueStepUpChallenge(
                    claims.getUserId(),
                    claims.getUsername(),
                    claims.getRole(),
                    destinationEmail
            );
            auditHook.recordEvent(
                    AuditService.EVENT_MFA_SENT,
                    claims.getUserId(),
                    AuditEventHook.RESULT_SUCCESS,
                    clientIp,
                    "Step-Up MFA OTP issued for Authorizer " + claims.getUsername(),
                    null
            );
            Map<String, Object> out = new LinkedHashMap<>();
            out.put(FIELD_MFA_CHALLENGE_ID, ch.getChallengeId());
            out.put("expiresInSec", ch.getExpiresInSec());
            return out;
        }
        throw new IllegalArgumentException(MSG_ACTION_NOT_READY);
    }

    private static ReadOnceChars extractSecretChars(Map<String, Object> data, String key) {
        String raw = MiniJson.requireString(data, key);
        char[] chars = raw.toCharArray();
        try {
            return new ReadOnceChars(chars);
        } finally {
            Arrays.fill(chars, WIPE_CHAR);
        }
    }

    private static byte[] encryptResponse(
            byte[] aesKey,
            String status,
            String code,
            String message,
            Map<String, Object> data) throws CryptoException {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put(M2mProtocol.FIELD_STATUS, status);
        payload.put(M2mProtocol.FIELD_CODE, code);
        payload.put(M2mProtocol.FIELD_MESSAGE, message);
        payload.put(M2mProtocol.FIELD_TIMESTAMP_MS, System.currentTimeMillis());
        payload.put(M2mProtocol.FIELD_DATA, data);

        byte[] plainBytes = MiniJson.toJson(payload).getBytes(StandardCharsets.UTF_8);
        byte[] iv = AesGcmUtil.generateRandomIv();
        byte[] ciphertext;
        try {
            ciphertext = AesGcmUtil.encrypt(aesKey, iv, plainBytes);
        } finally {
            AesGcmUtil.wipe(plainBytes);
        }

        Map<String, Object> outerResp = new LinkedHashMap<>();
        outerResp.put(FIELD_PROTOCOL_VERSION, PROTOCOL_VERSION);
        outerResp.put(FIELD_IV, Base64.getEncoder().encodeToString(iv));
        outerResp.put(FIELD_CIPHERTEXT, Base64.getEncoder().encodeToString(ciphertext));
        return MiniJson.toJson(outerResp).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] safeEncryptedError(byte[] aesKey, String code, String message) {
        try {
            return encryptResponse(aesKey, M2mProtocol.STATUS_ERROR, code,
                    message, Collections.<String, Object>emptyMap());
        } catch (CryptoException ex) {
            return M2mProtocol.buildErrorJsonBytes(code, message);
        }
    }
}
