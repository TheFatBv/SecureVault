package securevault.server.db;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.Optional;
import securevault.server.domain.RoleName;
import securevault.server.domain.Username;

/**
 * Parameterized queries over {@code users}, {@code roles}, and {@code user_credentials}.
 * Respects least privilege for {@code sv_core_app} (SELECT on users/roles; SELECT/UPDATE on user_credentials).
 */
public final class UserRepository implements UserAuthStore {

    private static final int PARAM_USERNAME = 1;
    private static final int PARAM_SUCCESS_USER_ID = 1;
    private static final int PARAM_LOCKED_UNTIL = 1;
    private static final int PARAM_LOCK_USER_ID = 2;

    private static final String COL_USER_ID = "user_id";
    private static final String COL_USERNAME = "username";
    private static final String COL_FIRST_NAME = "first_name";
    private static final String COL_LAST_NAME = "last_name";
    private static final String COL_EMAIL = "email";
    private static final String COL_IS_ACTIVE = "is_active";
    private static final String COL_ROLE_NAME = "role_name";
    private static final String COL_PASSWORD_HASH = "password_hash";
    private static final String COL_PASSWORD_SALT = "password_salt";
    private static final String COL_RSA_PUBLIC_KEY = "rsa_public_key";
    private static final String COL_LOCKED_UNTIL = "locked_until";

    private static final String SQL_FIND_BY_USERNAME =
            "SELECT u.user_id, u.username, u.first_name, u.last_name, u.email, u.is_active, "
            + "       r.name AS role_name, uc.password_hash, uc.password_salt, uc.rsa_public_key, uc.locked_until "
            + "  FROM users u "
            + "  INNER JOIN roles r ON u.role_id = r.role_id "
            + "  INNER JOIN user_credentials uc ON u.user_id = uc.user_id "
            + " WHERE u.username = ?";

    private static final String SQL_FIND_BY_ID =
            "SELECT u.user_id, u.username, u.first_name, u.last_name, u.email, u.is_active, "
            + "       r.name AS role_name, uc.password_hash, uc.password_salt, uc.rsa_public_key, uc.locked_until "
            + "  FROM users u "
            + "  INNER JOIN roles r ON u.role_id = r.role_id "
            + "  INNER JOIN user_credentials uc ON u.user_id = uc.user_id "
            + " WHERE u.user_id = ?";

    private static final String SQL_EXISTS_ACTIVE =
            "SELECT 1 FROM users WHERE username = ? AND is_active = TRUE LIMIT 1";

    private static final String SQL_RECORD_SUCCESS_LOGIN =
            "UPDATE user_credentials SET locked_until = NULL, last_login_at = NOW() WHERE user_id = ?";

    private static final String SQL_LOCK_UNTIL =
            "UPDATE user_credentials SET locked_until = ? WHERE user_id = ?";

    private final DatabaseConnectionFactory dbFactory;

    public UserRepository(DatabaseConnectionFactory dbFactory) {
        this.dbFactory = dbFactory;
    }

    public Optional<UserAuthRecord> findByUsername(Username username) throws SQLException {
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_FIND_BY_USERNAME)) {
            ps.setString(PARAM_USERNAME, username.value());
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(mapRecord(rs));
            }
        }
    }

    public Optional<UserAuthRecord> findById(int userId) throws SQLException {
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_FIND_BY_ID)) {
            ps.setInt(PARAM_SUCCESS_USER_ID, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(mapRecord(rs));
            }
        }
    }

    private static UserAuthRecord mapRecord(ResultSet rs) throws SQLException {
        return new UserAuthRecord(
                rs.getInt(COL_USER_ID),
                Username.of(rs.getString(COL_USERNAME)),
                rs.getString(COL_FIRST_NAME),
                rs.getString(COL_LAST_NAME),
                rs.getString(COL_EMAIL),
                rs.getBoolean(COL_IS_ACTIVE),
                RoleName.of(rs.getString(COL_ROLE_NAME)),
                rs.getString(COL_PASSWORD_HASH),
                rs.getString(COL_PASSWORD_SALT),
                rs.getString(COL_RSA_PUBLIC_KEY),
                rs.getTimestamp(COL_LOCKED_UNTIL)
        );
    }

    public boolean existsActiveUser(String rawUsername) throws SQLException {
        Username username = Username.of(rawUsername);
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_EXISTS_ACTIVE)) {
            ps.setString(PARAM_USERNAME, username.value());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    public void recordSuccessfulLogin(int userId) throws SQLException {
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_RECORD_SUCCESS_LOGIN)) {
            ps.setInt(PARAM_SUCCESS_USER_ID, userId);
            ps.executeUpdate();
        }
    }

    public void lockUserUntil(int userId, Timestamp lockedUntil) throws SQLException {
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_LOCK_UNTIL)) {
            ps.setTimestamp(PARAM_LOCKED_UNTIL, lockedUntil);
            ps.setInt(PARAM_LOCK_USER_ID, userId);
            ps.executeUpdate();
        }
    }

    public static final class UserAuthRecord {

        private final int userId;
        private final Username username;
        private final String firstName;
        private final String lastName;
        private final String email;
        private final boolean active;
        private final RoleName role;
        private final String passwordHash;
        private final String passwordSalt;
        private final String rsaPublicKeyBase64;
        private final Timestamp lockedUntil;

        public UserAuthRecord(
                int userId,
                Username username,
                String firstName,
                String lastName,
                String email,
                boolean active,
                RoleName role,
                String passwordHash,
                String passwordSalt,
                String rsaPublicKeyBase64,
                Timestamp lockedUntil) {
            this.userId = userId;
            this.username = username;
            this.firstName = firstName;
            this.lastName = lastName;
            this.email = email;
            this.active = active;
            this.role = role;
            this.passwordHash = passwordHash;
            this.passwordSalt = passwordSalt;
            this.rsaPublicKeyBase64 = rsaPublicKeyBase64;
            this.lockedUntil = lockedUntil;
        }

        public int getUserId() {
            return userId;
        }

        public Username getUsername() {
            return username;
        }

        public String getFirstName() {
            return firstName;
        }

        public String getLastName() {
            return lastName;
        }

        public String getEmail() {
            return email;
        }

        public boolean isActive() {
            return active;
        }

        public RoleName getRole() {
            return role;
        }

        public String getPasswordHash() {
            return passwordHash;
        }

        public String getPasswordSalt() {
            return passwordSalt;
        }

        public String getRsaPublicKeyBase64() {
            return rsaPublicKeyBase64;
        }

        public Timestamp getLockedUntil() {
            return lockedUntil;
        }
    }
}
