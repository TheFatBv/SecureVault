package securevault.server.db;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Append-only JDBC repository over {@code security_audit_log} and {@code event_types}.
 * Uses strictly {@code SELECT} and {@code INSERT} with {@link PreparedStatement} to honor
 * the MySQL least-privilege grants of {@code sv_core_app}.
 */
public final class AuditRepository implements AuditStore {

    private static final String SQL_LOAD_EVENT_TYPES =
            "SELECT event_type_id, code FROM event_types";

    private static final String SQL_BASE_SELECT =
            "SELECT a.event_id, a.timestamp_ms, a.user_id, u.username, "
            + "       a.event_type_id, et.code AS event_type_code, et.severity, "
            + "       a.result, a.source_ip, a.details, a.order_id, "
            + "       a.previous_hash, a.current_hash "
            + "  FROM security_audit_log a "
            + "  INNER JOIN event_types et ON a.event_type_id = et.event_type_id "
            + "  LEFT JOIN users u ON a.user_id = u.user_id ";

    private static final String SQL_FIND_LAST =
            SQL_BASE_SELECT + " ORDER BY a.event_id DESC LIMIT 1";

    private static final String SQL_FIND_ALL_ASC =
            SQL_BASE_SELECT + " ORDER BY a.event_id ASC";

    private static final String SQL_FIND_RECENT_DESC =
            SQL_BASE_SELECT + " ORDER BY a.event_id DESC LIMIT ? OFFSET ?";

    private static final String SQL_INSERT_RECORD =
            "INSERT INTO security_audit_log ("
            + "    event_id, timestamp_ms, user_id, event_type_id, result, "
            + "    source_ip, details, order_id, previous_hash, current_hash"
            + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    private final DatabaseConnectionFactory dbFactory;

    public AuditRepository(DatabaseConnectionFactory dbFactory) {
        this.dbFactory = dbFactory;
    }

    @Override
    public Map<String, Integer> loadEventTypeIdsByCode() throws AuditPersistenceException {
        Map<String, Integer> map = new HashMap<>();
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_LOAD_EVENT_TYPES);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                map.put(rs.getString("code"), rs.getInt("event_type_id"));
            }
            return Collections.unmodifiableMap(map);
        } catch (SQLException ex) {
            throw new AuditPersistenceException("Failed to load event_types catalog.", ex);
        }
    }

    @Override
    public Optional<AuditLogRecord> findLastRecord() throws AuditPersistenceException {
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_FIND_LAST);
             ResultSet rs = ps.executeQuery()) {
            if (!rs.next()) {
                return Optional.empty();
            }
            return Optional.of(mapRow(rs));
        } catch (SQLException ex) {
            throw new AuditPersistenceException("Failed to fetch last audit record.", ex);
        }
    }

    @Override
    public void appendRecord(AuditLogRecord record) throws AuditPersistenceException {
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_INSERT_RECORD)) {
            ps.setLong(1, record.getEventId());
            ps.setLong(2, record.getTimestampMs());
            if (record.getUserId() == null) {
                ps.setNull(3, Types.INTEGER);
            } else {
                ps.setInt(3, record.getUserId());
            }
            ps.setInt(4, record.getEventTypeId());
            ps.setString(5, record.getResult());
            ps.setString(6, record.getSourceIp());
            ps.setString(7, record.getDetails());
            if (record.getOrderId() == null) {
                ps.setNull(8, Types.BIGINT);
            } else {
                ps.setLong(8, record.getOrderId());
            }
            ps.setString(9, record.getPreviousHash());
            ps.setString(10, record.getCurrentHash());
            ps.executeUpdate();
        } catch (SQLException ex) {
            throw new AuditPersistenceException("Failed to append security_audit_log entry.", ex);
        }
    }

    @Override
    public List<AuditLogRecord> findAllOrderedByEventIdAsc() throws AuditPersistenceException {
        List<AuditLogRecord> list = new ArrayList<>();
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_FIND_ALL_ASC);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                list.add(mapRow(rs));
            }
            return Collections.unmodifiableList(list);
        } catch (SQLException ex) {
            throw new AuditPersistenceException("Failed to load full audit chain.", ex);
        }
    }

    @Override
    public List<AuditLogRecord> findRecentOrderedByEventIdDesc(int limit, int offset)
            throws AuditPersistenceException {
        List<AuditLogRecord> list = new ArrayList<>();
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_FIND_RECENT_DESC)) {
            ps.setInt(1, limit);
            ps.setInt(2, offset);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    list.add(mapRow(rs));
                }
            }
            return Collections.unmodifiableList(list);
        } catch (SQLException ex) {
            throw new AuditPersistenceException("Failed to query recent audit logs.", ex);
        }
    }

    private static AuditLogRecord mapRow(ResultSet rs) throws SQLException {
        int rawUid = rs.getInt("user_id");
        Integer userId = rs.wasNull() ? null : Integer.valueOf(rawUid);
        long rawOrderId = rs.getLong("order_id");
        Long orderId = rs.wasNull() ? null : Long.valueOf(rawOrderId);
        return new AuditLogRecord(
                rs.getLong("event_id"),
                rs.getLong("timestamp_ms"),
                userId,
                rs.getString("username"),
                rs.getInt("event_type_id"),
                rs.getString("event_type_code"),
                rs.getString("severity"),
                rs.getString("result"),
                rs.getString("source_ip"),
                rs.getString("details"),
                orderId,
                rs.getString("previous_hash"),
                rs.getString("current_hash")
        );
    }

    /**
     * Default event_type catalog IDs matching {@code sql/03_seed_data.sql}.
     */
    public static Map<String, Integer> defaultEventTypes() {
        Map<String, Integer> map = new HashMap<>();
        map.put("SYSTEM_GENESIS", 1);
        map.put("LOGIN_SUCCESS", 2);
        map.put("LOGIN_FAILED", 3);
        map.put("ACCOUNT_LOCKED", 4);
        map.put("MFA_SENT", 5);
        map.put("MFA_FAILED", 6);
        map.put("LOGOUT", 7);
        map.put("TOKEN_REVOKED", 8);
        map.put("TOKEN_INVALID", 9);
        map.put("HMAC_INVALID", 10);
        map.put("ORDER_CREATED", 11);
        map.put("ORDER_AUTHORIZED", 12);
        map.put("ORDER_REJECTED", 13);
        map.put("SIGNATURE_INVALID", 14);
        map.put("SOD_VIOLATION", 15);
        map.put("AUDIT_VERIFIED", 16);
        map.put("TAMPERING_DETECTED", 17);
        return Collections.unmodifiableMap(map);
    }
}
