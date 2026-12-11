package securevault.server.service;

/**
 * Step-Up MFA verification hook invoked during critical {@code ORDER_DECIDE} operations.
 * Connects directly to the Day 4 MFA challenge store.
 */
public interface MfaStepUpVerifier {

    boolean verifyStepUpOtp(int userId, String otpCode);
}
