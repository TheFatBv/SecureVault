package securevault.server.db;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import securevault.server.domain.TokenId;

/**
 * Repository for the {@code revoked_tokens} blacklist using parameterized {@link PreparedStatement} queries.
 */
public final class RevokedTokenRepository implements RevokedTokenStore {

    private static final int MIN_USER_ID = 1;
    private static final int MAX_REASON_LEN = 100;
    private static final int SUBSTRING_START = 0;
    private static final long MILLIS_PER_SECOND = 1000L;

    private static final int PARAM_CHECK_JTI = 1;
    private static final int PARAM_REVOKE_JTI = 1;
    private static final int PARAM_REVOKE_USER_ID = 2;
    private static final int PARAM_REVOKE_REASON = 3;
    private static final int PARAM_REVOKE_EXPIRES_AT = 4;

    private static final String SQL_IS_REVOKED =
            "SELECT 1 FROM revoked_tokens WHERE jti = ? AND expires_at > NOW() LIMIT 1";

    private static final String SQL_REVOKE_TOKEN =
            "INSERT INTO revoked_tokens (jti, user_id, reason, expires_at) VALUES (?, ?, ?, ?) "
            + "ON DUPLICATE KEY UPDATE reason = VALUES(reason)";

    private static final String ERR_INVALID_REVOKE_ARGS = "Invalid parameters for revoking token.";

    private final DatabaseConnectionFactory dbFactory;

    public RevokedTokenRepository(DatabaseConnectionFactory dbFactory) {
        this.dbFactory = dbFactory;
    }

    public boolean isTokenRevoked(String rawJti) throws SQLException {
        TokenId jti = TokenId.of(rawJti);
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_IS_REVOKED)) {
            ps.setString(PARAM_CHECK_JTI, jti.value());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    public void revokeToken(TokenId jti, int userId, String reason, long expiresAtEpochSec) throws SQLException {
        if (userId < MIN_USER_ID || reason == null || reason.trim().isEmpty()) {
            throw new IllegalArgumentException(ERR_INVALID_REVOKE_ARGS);
        }
        String sanitizedReason = reason.trim();
        if (sanitizedReason.length() > MAX_REASON_LEN) {
            sanitizedReason = sanitizedReason.substring(SUBSTRING_START, MAX_REASON_LEN);
        }
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_REVOKE_TOKEN)) {
            ps.setString(PARAM_REVOKE_JTI, jti.value());
            ps.setInt(PARAM_REVOKE_USER_ID, userId);
            ps.setString(PARAM_REVOKE_REASON, sanitizedReason);
            ps.setTimestamp(PARAM_REVOKE_EXPIRES_AT, new Timestamp(expiresAtEpochSec * MILLIS_PER_SECOND));
            ps.executeUpdate();
        }
    }
}
