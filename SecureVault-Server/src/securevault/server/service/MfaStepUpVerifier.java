package securevault.server.service;

import securevault.common.security.ReadOnceChars;

/**
 * Step-Up MFA verification hook invoked during critical {@code ORDER_DECIDE} operations.
 * Connects directly to the Day 4 MFA challenge store.
 */
public interface MfaStepUpVerifier {

    boolean verifyStepUpOtp(int userId, String otpCode);

    default boolean verifyStepUpOtp(int userId, String challengeId, String otpCode) {
        return verifyStepUpOtp(userId, otpCode);
    }

    default boolean verifyStepUpOtp(int userId, String challengeId, ReadOnceChars otpContainer) {
        if (otpContainer != null) {
            otpContainer.close();
        }
        return false;
    }
}
