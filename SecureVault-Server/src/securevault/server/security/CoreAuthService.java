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
import securevault.server.service.MfaStepUpVerifier;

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
        return loginWithOutcome(username, passwordContainer).getResponseData();
    }

    public LoginOutcome loginWithOutcome(Username username, ReadOnceChars passwordContainer)
            throws SQLException, CryptoException, CoreAuthException {
        Optional<UserRepository.UserAuthRecord> found = userStore.findByUsername(username);
        if (!found.isPresent()) {
            passwordContainer.close();
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_CREDENTIALS);
        }

        UserRepository.UserAuthRecord user = found.get();
        if (!user.isActive() || isCurrentlyLocked(user.getLockedUntil())) {
            passwordContainer.close();
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_CREDENTIALS, user.getUserId(), false);
        }

        boolean validPassword = PasswordHashUtil.verifyPassword(
                passwordContainer, user.getPasswordHash(), user.getPasswordSalt());
        if (!validPassword) {
            Timestamp lockUntil = attemptTracker.recordFailure(user.getUserId());
            boolean lockedNow = lockUntil != null;
            if (lockedNow) {
                userStore.lockUserUntil(user.getUserId(), lockUntil);
            }
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_CREDENTIALS, user.getUserId(), lockedNow);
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
        return new LoginOutcome(user.getUserId(), data);
    }

    public Map<String, Object> verifyMfa(String challengeId, ReadOnceChars otpContainer)
            throws SQLException, TokenException, CoreAuthException {
        return verifyMfaWithOutcome(challengeId, otpContainer).getResponseData();
    }

    public MfaOutcome verifyMfaWithOutcome(String challengeId, ReadOnceChars otpContainer)
            throws SQLException, TokenException, CoreAuthException {
        MfaChallengeStore.VerificationResult mfaResult = mfaStore.verifyAndConsume(challengeId, otpContainer);
        if (!mfaResult.isValid()) {
            Integer failedUserId = mfaResult.getUserId() > 0 ? mfaResult.getUserId() : null;
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_MFA, failedUserId, false);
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
        return new MfaOutcome(mfaResult.getUserId(), data);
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
     * Resolves the registered email address for an active user from the persistent store.
     */
    public String findUserEmail(int userId) throws SQLException, CoreAuthException {
        Optional<UserRepository.UserAuthRecord> found = userStore.findById(userId);
        if (!found.isPresent()) {
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_CREDENTIALS, userId, false);
        }
        UserRepository.UserAuthRecord user = found.get();
        if (!user.isActive() || isCurrentlyLocked(user.getLockedUntil())) {
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_CREDENTIALS, userId, false);
        }
        String email = user.getEmail();
        if (email == null || email.trim().isEmpty()) {
            throw new CoreAuthException(CODE_UNAUTHORIZED, ERR_INVALID_CREDENTIALS, userId, false);
        }
        return email.trim();
    }

    /**
     * Verifies a one-time Step-Up MFA code issued for {@code userId} (used by {@code ORDER_DECIDE}).
     */
    public boolean verifyStepUpOtp(int userId, String otpCode) {
        return verifyStepUpOtp(userId, null, otpCode);
    }

    /**
     * Verifies a one-time Step-Up MFA code with optional {@code challengeId} correlation.
     */
    public boolean verifyStepUpOtp(int userId, String challengeId, String otpCode) {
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
        return verifyStepUpOtp(userId, challengeId, otpContainer);
    }

    /**
     * Verifies a one-time Step-Up MFA code held in a wipeable {@link ReadOnceChars} container.
     */
    public boolean verifyStepUpOtp(int userId, String challengeId, ReadOnceChars otpContainer) {
        return mfaStore.verifyAndConsumeForUser(userId, challengeId, otpContainer);
    }

    /**
     * Returns an {@link MfaStepUpVerifier} enforcing {@code mfaChallengeId} correlation
     * and {@link ReadOnceChars} wiping.
     */
    public MfaStepUpVerifier asStepUpVerifier() {
        return new MfaStepUpVerifier() {
            @Override
            public boolean verifyStepUpOtp(int userId, String otpCode) {
                return CoreAuthService.this.verifyStepUpOtp(userId, null, otpCode);
            }

            @Override
            public boolean verifyStepUpOtp(int userId, String challengeId, String otpCode) {
                return CoreAuthService.this.verifyStepUpOtp(userId, challengeId, otpCode);
            }

            @Override
            public boolean verifyStepUpOtp(int userId, String challengeId, ReadOnceChars otpContainer) {
                return CoreAuthService.this.verifyStepUpOtp(userId, challengeId, otpContainer);
            }
        };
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

    public static final class LoginOutcome {
        private final int userId;
        private final Map<String, Object> responseData;

        LoginOutcome(int userId, Map<String, Object> responseData) {
            this.userId = userId;
            this.responseData = responseData;
        }

        public int getUserId() {
            return userId;
        }

        public Map<String, Object> getResponseData() {
            return responseData;
        }
    }

    public static final class MfaOutcome {
        private final int userId;
        private final Map<String, Object> responseData;

        MfaOutcome(int userId, Map<String, Object> responseData) {
            this.userId = userId;
            this.responseData = responseData;
        }

        public int getUserId() {
            return userId;
        }

        public Map<String, Object> getResponseData() {
            return responseData;
        }
    }

    public static final class CoreAuthException extends Exception {
        private final String errorCode;
        private final Integer userId;
        private final boolean accountLocked;

        public CoreAuthException(String errorCode, String message) {
            this(errorCode, message, null, false);
        }

        public CoreAuthException(String errorCode, String message, Integer userId, boolean accountLocked) {
            super(message);
            this.errorCode = errorCode;
            this.userId = userId;
            this.accountLocked = accountLocked;
        }

        public String getErrorCode() {
            return errorCode;
        }

        public Integer getUserId() {
            return userId;
        }

        public boolean isAccountLocked() {
            return accountLocked;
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
