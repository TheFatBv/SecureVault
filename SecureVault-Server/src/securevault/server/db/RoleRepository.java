package securevault.server.db;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import securevault.server.domain.RoleName;

/**
 * Read-only access to the {@code roles} table using parameterized {@link PreparedStatement} queries.
 */
public final class RoleRepository {

    private static final int PARAM_ROLE_NAME = 1;

    private static final String COL_ROLE_ID = "role_id";
    private static final String COL_NAME = "name";
    private static final String COL_DESCRIPTION = "description";

    private static final String SQL_FIND_ALL =
            "SELECT role_id, name, description FROM roles ORDER BY role_id";
    private static final String SQL_FIND_BY_NAME =
            "SELECT role_id, name, description FROM roles WHERE name = ?";

    private final DatabaseConnectionFactory dbFactory;

    public RoleRepository(DatabaseConnectionFactory dbFactory) {
        this.dbFactory = dbFactory;
    }

    public List<RoleRecord> findAll() throws SQLException {
        List<RoleRecord> list = new ArrayList<>();
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_FIND_ALL);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                list.add(mapRow(rs));
            }
        }
        return list;
    }

    public Optional<RoleRecord> findByName(RoleName roleName) throws SQLException {
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_FIND_BY_NAME)) {
            ps.setString(PARAM_ROLE_NAME, roleName.value());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(mapRow(rs)) : Optional.empty();
            }
        }
    }

    private static RoleRecord mapRow(ResultSet rs) throws SQLException {
        return new RoleRecord(
                rs.getInt(COL_ROLE_ID),
                RoleName.of(rs.getString(COL_NAME)),
                rs.getString(COL_DESCRIPTION)
        );
    }

    public static final class RoleRecord {

        private final int roleId;
        private final RoleName name;
        private final String description;

        public RoleRecord(int roleId, RoleName name, String description) {
            this.roleId = roleId;
            this.name = name;
            this.description = description;
        }

        public int getRoleId() {
            return roleId;
        }

        public RoleName getName() {
            return name;
        }

        public String getDescription() {
            return description;
        }
    }
}
