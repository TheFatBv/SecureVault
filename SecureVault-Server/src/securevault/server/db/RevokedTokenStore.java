package securevault.server.db;

import java.sql.SQLException;
import securevault.server.domain.TokenId;

/**
 * Abstraction for token revocation checks and blacklist insertion.
 */
public interface RevokedTokenStore {

    boolean isTokenRevoked(String rawJti) throws SQLException;

    void revokeToken(TokenId jti, int userId, String reason, long expiresAtEpochSec) throws SQLException;
}
