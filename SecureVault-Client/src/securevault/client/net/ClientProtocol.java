package securevault.client.net;

/**
 * Constants for the Client &lt;-&gt; Core Hybrid Envelope and Auth actions (Protocol v1.0).
 * Complements {@link securevault.common.net.M2mProtocol}.
 */
public final class ClientProtocol {

    public static final String PROTOCOL_VERSION = "1.0";

    // Outer hybrid envelope
    public static final String FIELD_PROTOCOL_VERSION = "protocolVersion";
    public static final String FIELD_ENCRYPTED_AES_KEY = "encryptedAesKey";
    public static final String FIELD_IV = "iv";
    public static final String FIELD_CIPHERTEXT = "ciphertext";

    // Inner payload
    public static final String FIELD_TOKEN = "token";
    public static final String FIELD_NONCE = "nonce";

    // Auth actions
    public static final String ACTION_AUTH_LOGIN = "AUTH_LOGIN";
    public static final String ACTION_AUTH_VERIFY_MFA = "AUTH_VERIFY_MFA";
    public static final String ACTION_AUTH_LOGOUT = "AUTH_LOGOUT";

    // Auth payload fields (Request & Response)
    public static final String FIELD_USERNAME = "username";
    public static final String FIELD_PASSWORD_CHARS = "passwordChars";
    public static final String FIELD_MFA_CHALLENGE_ID = "mfaChallengeId";
    public static final String FIELD_OTP_CODE = "otpCode";
    public static final String FIELD_EXPIRES_IN_SEC = "expiresInSec";
    public static final String FIELD_ROLE = "role";
    public static final String FIELD_EXPIRES_AT_EPOCH_SEC = "expiresAtEpochSec";

    // Additional Core error codes
    public static final String CODE_UNAUTHORIZED = "401_UNAUTHORIZED";
    public static final String CODE_FORBIDDEN = "403_FORBIDDEN";
    public static final String CODE_REPLAY_DETECTED = "409_REPLAY_DETECTED";

    private ClientProtocol() {
    }
}
