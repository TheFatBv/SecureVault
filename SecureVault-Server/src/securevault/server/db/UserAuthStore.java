package securevault.server.db;

import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.Optional;
import securevault.server.domain.Username;

/**
 * Abstraction for user authentication lookup and lockout state updates.
 */
public interface UserAuthStore {

    Optional<UserRepository.UserAuthRecord> findByUsername(Username username) throws SQLException;

    default Optional<UserRepository.UserAuthRecord> findById(int userId) throws SQLException {
        return Optional.empty();
    }

    void recordSuccessfulLogin(int userId) throws SQLException;

    void lockUserUntil(int userId, Timestamp lockedUntil) throws SQLException;
}
