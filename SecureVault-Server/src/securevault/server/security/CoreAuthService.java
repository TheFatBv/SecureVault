package securevault.server.security;

import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import securevault.common.crypto.CryptoException;
import securevault.common.security.ReadOnceChars;
import securevault.server.db.RevokedTokenStore;
import securevault.server.db.UserAuthStore;
import securevault.server.db.UserRepository;
import securevault.server.domain.TokenId;
import securevault.server.domain.Username;

/**
 * Core authentication, MFA challenge verification, token issuance/revocation,
 * and RBAC enforcement service for Day 4.
 */
public final class CoreAuthService {

    public static final String CODE_UNAUTHORIZED = "401_UNAUTHORIZED";
    public static final String CODE_FORBIDDEN = "403_FORBIDDEN";

    private static final String LOGOUT_REASON = "USER_LOGOUT";
    private static final String ERR_INVALID_CREDENTIALS = "Invalid credentials or account unavailable.";
    private static final String ERR_INVALID_MFA = "Invalid or expired MFA code.";
    private static final String ERR_INVALID_TOKEN = "Invalid, expired, or revoked access token.";
    private static final String ERR_FORBIDDEN = "Access denied for current role.";

    private final UserAuthStore userStore;
    private final RevokedTokenStore revokedTokenStore;
    private final TokenManager tokenManager;
    private final MfaChallengeStore mfaStore;
    private final MfaDeliveryService mfaDelivery;
    private final LoginAttemptTracker attemptTracker;
    private final long tokenTtlSeconds;

    private CoreAuthService(Builder builder) {
        this.userStore = builder.userStore;
        this.revokedTokenStore = builder.revokedTokenStore;
        this.tokenManager = builder.tokenManager;
        this.mfaStore = builder.mfaStore;
        this.mfaDelivery = builder.mfaDelivery;
        this.attemptTracker = builder.attemptTracker;
        this.tokenTtlSeconds = builder.tokenTtlSeconds;
    }

    public Map<String, Object> login(Username username, ReadOnceChars passwordContainer)
            throws SQLException, CryptoException, CoreAuthException {
        Optional<UserRepository.UserAuthRecord> found = userStore.findByUsername(username);
        if (!found.isPresent()) {
            passwordContainer.close();
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_CREDENTIALS);
        }

        UserRepository.UserAuthRecord user = found.get();
        if (!user.isActive() || isCurrentlyLocked(user.getLockedUntil())) {
            passwordContainer.close();
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_CREDENTIALS);
        }

        boolean validPassword = PasswordHashUtil.verifyPassword(
                passwordContainer, user.getPasswordHash(), user.getPasswordSalt());
        if (!validPassword) {
            Timestamp lockUntil = attemptTracker.recordFailure(user.getUserId());
            if (lockUntil != null) {
                userStore.lockUserUntil(user.getUserId(), lockUntil);
            }
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_CREDENTIALS);
        }

        MfaChallengeStore.IssuedChallenge challenge = mfaStore.issueChallenge(
                user.getUserId(),
                user.getUsername().value(),
                user.getRole().value(),
                user.getEmail()
        );
        mfaDelivery.deliverOtp(
                user.getUsername().value(),
                challenge.getDestinationEmail(),
                challenge.getOtpChars(),
                challenge.getExpiresInSec()
        );

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("mfaChallengeId", challenge.getChallengeId());
        data.put("expiresInSec", challenge.getExpiresInSec());
        return data;
    }

    public Map<String, Object> verifyMfa(String challengeId, ReadOnceChars otpContainer)
            throws SQLException, TokenException, CoreAuthException {
        MfaChallengeStore.VerificationResult mfaResult = mfaStore.verifyAndConsume(challengeId, otpContainer);
        if (!mfaResult.isValid()) {
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_MFA);
        }

        attemptTracker.reset(mfaResult.getUserId());
        userStore.recordSuccessfulLogin(mfaResult.getUserId());

        String token = tokenManager.generateToken(
                mfaResult.getUserId(),
                mfaResult.getUsername(),
                mfaResult.getRole(),
                tokenTtlSeconds
        );
        TokenClaims claims = tokenManager.verifyAndParse(token);

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("token", token);
        data.put("username", claims.getUsername());
        data.put("role", claims.getRole());
        data.put("expiresAtEpochSec", claims.getExpiresAtEpochSec());
        return data;
    }

    public TokenClaims authenticateAndAuthorize(String action, String rawToken)
            throws SQLException, CoreAuthException {
        if (rawToken == null || rawToken.trim().isEmpty()) {
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_TOKEN);
        }

        TokenClaims claims;
        try {
            claims = tokenManager.verifyAndParse(rawToken);
        } catch (TokenException ex) {
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_TOKEN);
        }

        if (revokedTokenStore.isTokenRevoked(claims.getTokenId())) {
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_TOKEN);
        }

        if (!RbacPolicy.isRoleAllowed(action, claims.getRole())) {
            throw new CoreAuthException(CODE_FORBIDDEN, ERR_FORBIDDEN);
        }
        return claims;
    }

    public void logout(TokenClaims claims) throws SQLException {
        revokedTokenStore.revokeToken(
                TokenId.of(claims.getTokenId()),
                claims.getUserId(),
                LOGOUT_REASON,
                claims.getExpiresAtEpochSec()
        );
    }

    /**
     * Verifies a one-time Step-Up MFA code issued for {@code userId} (used by {@code ORDER_DECIDE}).
     */
    public boolean verifyStepUpOtp(int userId, String otpCode) {
        if (otpCode == null || otpCode.trim().isEmpty()) {
            return false;
        }
        char[] otpChars = otpCode.trim().toCharArray();
        ReadOnceChars otpContainer;
        try {
            otpContainer = new ReadOnceChars(otpChars);
        } finally {
            Arrays.fill(otpChars, '\0');
        }
        return mfaStore.verifyAndConsumeForUser(userId, otpContainer);
    }

    /**
     * Issues and delivers a fresh Step-Up MFA challenge for an already-authenticated user.
     */
    public MfaChallengeStore.IssuedChallenge issueStepUpChallenge(
            int userId, String username, String role, String email) {
        MfaChallengeStore.IssuedChallenge challenge = mfaStore.issueChallenge(
                userId, username, role, email
        );
        mfaDelivery.deliverOtp(
                username,
                challenge.getDestinationEmail(),
                challenge.getOtpChars(),
                challenge.getExpiresInSec()
        );
        return challenge;
    }

    private static boolean isCurrentlyLocked(Timestamp lockedUntil) {
        return lockedUntil != null && lockedUntil.getTime() > System.currentTimeMillis();
    }

    public static final class CoreAuthException extends Exception {
        private final String errorCode;

        public CoreAuthException(String errorCode, String message) {
            super(message);
            this.errorCode = errorCode;
        }

        public String getErrorCode() {
            return errorCode;
        }
    }

    public static final class Builder {
        private UserAuthStore userStore;
        private RevokedTokenStore revokedTokenStore;
        private TokenManager tokenManager;
        private MfaChallengeStore mfaStore = new MfaChallengeStore();
        private MfaDeliveryService mfaDelivery = new MfaDeliveryService.ConsoleMfaDeliveryService();
        private LoginAttemptTracker attemptTracker = new LoginAttemptTracker();
        private long tokenTtlSeconds = 900L;

        public Builder userStore(UserAuthStore userStore) {
            this.userStore = userStore;
            return this;
        }

        public Builder revokedTokenStore(RevokedTokenStore revokedTokenStore) {
            this.revokedTokenStore = revokedTokenStore;
            return this;
        }

        public Builder tokenManager(TokenManager tokenManager) {
            this.tokenManager = tokenManager;
            return this;
        }

        public Builder mfaStore(MfaChallengeStore mfaStore) {
            this.mfaStore = mfaStore;
            return this;
        }

        public Builder mfaDelivery(MfaDeliveryService mfaDelivery) {
            this.mfaDelivery = mfaDelivery;
            return this;
        }

        public Builder attemptTracker(LoginAttemptTracker attemptTracker) {
            this.attemptTracker = attemptTracker;
            return this;
        }

        public Builder tokenTtlSeconds(long tokenTtlSeconds) {
            this.tokenTtlSeconds = tokenTtlSeconds;
            return this;
        }

        public CoreAuthService build() {
            if (userStore == null || revokedTokenStore == null || tokenManager == null) {
                throw new IllegalStateException("userStore, revokedTokenStore, and tokenManager are required.");
            }
            return new CoreAuthService(this);
        }
    }
}
