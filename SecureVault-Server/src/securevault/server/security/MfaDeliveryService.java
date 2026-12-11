package securevault.server.security;

import java.util.Arrays;
import securevault.common.security.ReadOnceChars;

/**
 * Delivery channel abstraction for one-time MFA codes.
 */
public interface MfaDeliveryService {

    void deliverOtp(String username, String destinationEmail, ReadOnceChars otpChars, long expiresInSec);

    /**
     * Local demo/console delivery service that prints the dynamic OTP to server stdout
     * and immediately wipes the {@code char[]} buffer.
     */
    final class ConsoleMfaDeliveryService implements MfaDeliveryService {

        private static final char WIPE_CHAR = '\0';

        @Override
        public void deliverOtp(String username, String destinationEmail, ReadOnceChars otpChars, long expiresInSec) {
            char[] digits = otpChars.consume();
            try {
                System.out.printf("[Core-MFA] OTP para %s (%s): %s (expira en %d s)%n",
                        username, destinationEmail, new String(digits), expiresInSec);
            } finally {
                Arrays.fill(digits, WIPE_CHAR);
            }
        }
    }
}
