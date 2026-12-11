package securevault.client.security;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import securevault.client.net.ClientProtocol;
import securevault.client.net.ClientResponse;
import securevault.client.net.HybridTransportClient;
import securevault.common.crypto.CryptoException;
import securevault.common.security.ReadOnceChars;

/**
 * Coordinates Day 4 authentication flows (AUTH_LOGIN, AUTH_VERIFY_MFA, AUTH_LOGOUT)
 * over {@link HybridTransportClient}.
 */
public final class AuthService {

    private static final long DEFAULT_CHALLENGE_TTL_SEC = 120L;
    private static final char WIPE_CHAR = '\0';

    private final HybridTransportClient transport;

    public AuthService(HybridTransportClient transport) {
        this.transport = transport;
    }

    public MfaChallengeResult login(String username, ReadOnceChars password)
            throws IOException, CryptoException, AuthException {
        Map<String, String> publicFields = new LinkedHashMap<>();
        publicFields.put(ClientProtocol.FIELD_USERNAME, username);
        Map<String, ReadOnceChars> secretFields = new LinkedHashMap<>();
        secretFields.put(ClientProtocol.FIELD_PASSWORD_CHARS, password);

        ClientResponse response = transport.send(
                ClientProtocol.ACTION_AUTH_LOGIN, null, publicFields, secretFields);
        if (!response.isSuccess()) {
            throw new AuthException(response.getCode(), response.getMessage());
        }
        String challengeId = response.requireDataString(ClientProtocol.FIELD_MFA_CHALLENGE_ID);
        long expiresInSec = response.getOptionalDataLong(
                ClientProtocol.FIELD_EXPIRES_IN_SEC, DEFAULT_CHALLENGE_TTL_SEC);
        return new MfaChallengeResult(challengeId, expiresInSec);
    }

    public ClientSession verifyMfa(String mfaChallengeId, ReadOnceChars otpCode)
            throws IOException, CryptoException, AuthException {
        Map<String, String> publicFields = new LinkedHashMap<>();
        publicFields.put(ClientProtocol.FIELD_MFA_CHALLENGE_ID, mfaChallengeId);
        Map<String, ReadOnceChars> secretFields = new LinkedHashMap<>();
        secretFields.put(ClientProtocol.FIELD_OTP_CODE, otpCode);

        ClientResponse response = transport.send(
                ClientProtocol.ACTION_AUTH_VERIFY_MFA, null, publicFields, secretFields);
        if (!response.isSuccess()) {
            throw new AuthException(response.getCode(), response.getMessage());
        }

        String rawToken = response.requireDataString(ClientProtocol.FIELD_TOKEN);
        char[] tokenChars = rawToken.toCharArray();
        try {
            String username = response.requireDataString(ClientProtocol.FIELD_USERNAME);
            String role = response.requireDataString(ClientProtocol.FIELD_ROLE);
            long exp = response.getOptionalDataLong(ClientProtocol.FIELD_EXPIRES_AT_EPOCH_SEC, 0L);
            return new ClientSession(tokenChars, username, role, exp);
        } finally {
            Arrays.fill(tokenChars, WIPE_CHAR);
        }
    }

    public ClientResponse logout(ClientSession session) throws IOException, CryptoException {
        if (session == null || !session.isActive()) {
            return null;
        }
        char[] tokenChars = session.copyTokenChars();
        try {
            return transport.send(
                    ClientProtocol.ACTION_AUTH_LOGOUT,
                    tokenChars,
                    Collections.<String, String>emptyMap(),
                    Collections.<String, ReadOnceChars>emptyMap()
            );
        } finally {
            Arrays.fill(tokenChars, WIPE_CHAR);
            session.clear();
        }
    }

    public static final class MfaChallengeResult {

        private final String challengeId;
        private final long expiresInSec;

        public MfaChallengeResult(String challengeId, long expiresInSec) {
            this.challengeId = challengeId;
            this.expiresInSec = expiresInSec;
        }

        public String getChallengeId() {
            return challengeId;
        }

        public long getExpiresInSec() {
            return expiresInSec;
        }
    }

    public static final class AuthException extends Exception {

        private final String code;

        public AuthException(String code, String message) {
            super(message);
            this.code = code;
        }

        public String getCode() {
            return code;
        }
    }
}
