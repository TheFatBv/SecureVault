package securevault.server.db;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import securevault.common.net.OrderProtocol;
import securevault.server.domain.ValidatedAttachment.AllowedFileType;

/**
 * Parameterized JDBC repository over {@code orders}, {@code order_files}, and {@code order_decisions}.
 * Respects least privilege for {@code sv_core_app} (SELECT/INSERT/UPDATE on orders;
 * SELECT/INSERT only on order_files and order_decisions) using atomic transactions.
 */
public final class OrderRepository implements OrderStore {

    private static final String SQLSTATE_CUSTOM_TRIGGER = "45000";
    private static final String SQLSTATE_INTEGRITY_PREFIX = "23";
    private static final String MSG_TOKEN_SOD = "Segregation of Duties";
    private static final String MSG_TOKEN_RBAC = "RBAC violation";
    private static final String MSG_TOKEN_NONCE = "nonce";
    private static final int FIRST_COL = 1;
    private static final int ZERO_ROWS = 0;

    private static final String SQL_FIND_STATUS_ID =
            "SELECT status_id FROM order_statuses WHERE code = ?";

    private static final String SQL_INSERT_ORDER =
            "INSERT INTO orders ("
            + "    folio, requester_id, status_id, encrypted_amount, encrypted_beneficiary, "
            + "    encrypted_description, request_nonce, request_timestamp_ms, "
            + "    canonical_order_hash, requester_signature"
            + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String SQL_INSERT_ORDER_FILE =
            "INSERT INTO order_files ("
            + "    order_id, file_index, file_type_id, encrypted_filename, "
            + "    size_bytes, sha256_hash, encrypted_content"
            + ") VALUES (?, ?, ?, ?, ?, ?, ?)";

    private static final String SQL_FIND_PENDING =
            "SELECT o.order_id, o.folio, o.requester_id, u.username AS requester_username, "
            + "       s.code AS status_code, o.encrypted_amount, o.encrypted_beneficiary, "
            + "       o.encrypted_description, o.request_nonce, o.request_timestamp_ms, "
            + "       o.canonical_order_hash, o.requester_signature, o.created_at "
            + "  FROM orders o "
            + "  INNER JOIN users u ON o.requester_id = u.user_id "
            + "  INNER JOIN order_statuses s ON o.status_id = s.status_id "
            + " WHERE s.code = ? "
            + " ORDER BY o.created_at ASC "
            + " LIMIT ? OFFSET ?";

    private static final String SQL_FIND_BY_ID =
            "SELECT o.order_id, o.folio, o.requester_id, u.username AS requester_username, "
            + "       s.code AS status_code, o.encrypted_amount, o.encrypted_beneficiary, "
            + "       o.encrypted_description, o.request_nonce, o.request_timestamp_ms, "
            + "       o.canonical_order_hash, o.requester_signature, o.created_at "
            + "  FROM orders o "
            + "  INNER JOIN users u ON o.requester_id = u.user_id "
            + "  INNER JOIN order_statuses s ON o.status_id = s.status_id "
            + " WHERE o.order_id = ?";

    private static final String SQL_FIND_FILES_BY_ORDER =
            "SELECT f.file_id, f.file_index, f.file_type_id, ft.mime_type, "
            + "       f.encrypted_filename, f.size_bytes, f.sha256_hash, f.encrypted_content "
            + "  FROM order_files f "
            + "  INNER JOIN file_types ft ON f.file_type_id = ft.file_type_id "
            + " WHERE f.order_id = ? "
            + " ORDER BY f.file_index ASC";

    private static final String SQL_FIND_DECISION_BY_ORDER =
            "SELECT authorizer_id, encrypted_comment, decision_nonce, decision_timestamp_ms, "
            + "       authorizer_signature, decided_at "
            + "  FROM order_decisions "
            + " WHERE order_id = ?";

    private static final String SQL_INSERT_DECISION =
            "INSERT INTO order_decisions ("
            + "    order_id, authorizer_id, encrypted_comment, decision_nonce, "
            + "    decision_timestamp_ms, authorizer_signature"
            + ") VALUES (?, ?, ?, ?, ?, ?)";

    private static final String SQL_UPDATE_ORDER_STATUS =
            "UPDATE orders SET status_id = ? "
            + " WHERE order_id = ? "
            + "   AND status_id = (SELECT status_id FROM order_statuses WHERE code = ?)";

    private static final String ERR_LOAD_FILE_TYPES = "Failed to load allowed file types.";
    private static final String ERR_MISSING_STATUS = "Order status catalog entry not found.";
    private static final String ERR_NO_GENERATED_ID = "Database did not return generated order_id.";
    private static final String ERR_PERSIST_ORDER = "Failed to persist encrypted financial order.";
    private static final String ERR_QUERY_ORDERS = "Failed to query financial orders.";
    private static final String ERR_PERSIST_DECISION = "Failed to record order decision.";
    private static final String ERR_DUPLICATE_NONCE = "Duplicate replay nonce detected in database.";
    private static final String ERR_DUPLICATE_ORDER = "Duplicate order folio or decision already exists.";
    private static final String ERR_SOD_DB = "Segregation of Duties violation enforced by database.";
    private static final String ERR_RBAC_DB = "RBAC policy violation enforced by database.";
    private static final String ERR_ORDER_STATE_DB = "Order is not eligible for decision.";

    private final DatabaseConnectionFactory dbFactory;
    private final FileTypeRepository fileTypeRepository;

    public OrderRepository(DatabaseConnectionFactory dbFactory) {
        this.dbFactory = dbFactory;
        this.fileTypeRepository = new FileTypeRepository(dbFactory);
    }

    @Override
    public List<AllowedFileType> loadAllowedFileTypes() throws OrderPersistenceException {
        try {
            List<AllowedFileType> types = fileTypeRepository.findAll();
            return types.isEmpty() ? FileTypeRepository.defaultAllowlist() : types;
        } catch (SQLException ex) {
            throw new OrderPersistenceException(
                    OrderProtocol.CODE_INTERNAL_ERROR, ERR_LOAD_FILE_TYPES, ex
            );
        }
    }

    @Override
    public long insertOrderWithFiles(NewOrderRecord order, List<NewOrderFileRecord> files)
            throws OrderPersistenceException {
        Connection conn = null;
        try {
            conn = dbFactory.getConnection();
            conn.setAutoCommit(false);

            int pendingStatusId = resolveStatusId(conn, OrderProtocol.STATUS_PENDING);
            long orderId = insertOrderRow(conn, order, pendingStatusId);
            insertFileRows(conn, orderId, files);

            conn.commit();
            return orderId;
        } catch (SQLException ex) {
            rollbackQuietly(conn);
            throw translateSqlException(ex, ERR_PERSIST_ORDER);
        } finally {
            closeQuietly(conn);
        }
    }

    @Override
    public List<StoredOrder> findPendingOrders(int limit, int offset) throws OrderPersistenceException {
        List<StoredOrder> orders = new ArrayList<>();
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_FIND_PENDING)) {
            ps.setString(1, OrderProtocol.STATUS_PENDING);
            ps.setInt(2, limit);
            ps.setInt(3, offset);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    long orderId = rs.getLong("order_id");
                    List<StoredOrderFile> files = loadFiles(conn, orderId);
                    orders.add(mapOrderRow(rs, files, null));
                }
            }
            return Collections.unmodifiableList(orders);
        } catch (SQLException ex) {
            throw new OrderPersistenceException(
                    OrderProtocol.CODE_INTERNAL_ERROR, ERR_QUERY_ORDERS, ex
            );
        }
    }

    @Override
    public Optional<StoredOrder> findOrderById(long orderId) throws OrderPersistenceException {
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_FIND_BY_ID)) {
            ps.setLong(1, orderId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                List<StoredOrderFile> files = loadFiles(conn, orderId);
                StoredOrderDecision decision = loadDecision(conn, orderId);
                return Optional.of(mapOrderRow(rs, files, decision));
            }
        } catch (SQLException ex) {
            throw new OrderPersistenceException(
                    OrderProtocol.CODE_INTERNAL_ERROR, ERR_QUERY_ORDERS, ex
            );
        }
    }

    @Override
    public void recordDecisionAndUpdateStatus(NewOrderDecisionRecord decision)
            throws OrderPersistenceException {
        Connection conn = null;
        try {
            conn = dbFactory.getConnection();
            conn.setAutoCommit(false);

            int targetStatusId = resolveStatusId(conn, decision.getTargetOrderStatusCode());

            try (PreparedStatement psDecision = conn.prepareStatement(SQL_INSERT_DECISION)) {
                psDecision.setLong(1, decision.getOrderId());
                psDecision.setInt(2, decision.getAuthorizerId());
                if (decision.getEncryptedComment() == null) {
                    psDecision.setNull(3, Types.VARBINARY);
                } else {
                    psDecision.setBytes(3, decision.getEncryptedComment());
                }
                psDecision.setString(4, decision.getDecisionNonce());
                psDecision.setLong(5, decision.getDecisionTimestampMs());
                psDecision.setString(6, decision.getAuthorizerSignature());
                psDecision.executeUpdate();
            }

            try (PreparedStatement psUpdate = conn.prepareStatement(SQL_UPDATE_ORDER_STATUS)) {
                psUpdate.setInt(1, targetStatusId);
                psUpdate.setLong(2, decision.getOrderId());
                psUpdate.setString(3, OrderProtocol.STATUS_PENDING);
                int updated = psUpdate.executeUpdate();
                if (updated == ZERO_ROWS) {
                    throw new OrderPersistenceException(
                            OrderProtocol.CODE_BAD_REQUEST, ERR_ORDER_STATE_DB
                    );
                }
            }

            conn.commit();
        } catch (OrderPersistenceException ex) {
            rollbackQuietly(conn);
            throw ex;
        } catch (SQLException ex) {
            rollbackQuietly(conn);
            throw translateSqlException(ex, ERR_PERSIST_DECISION);
        } finally {
            closeQuietly(conn);
        }
    }

    private int resolveStatusId(Connection conn, String statusCode)
            throws SQLException, OrderPersistenceException {
        try (PreparedStatement ps = conn.prepareStatement(SQL_FIND_STATUS_ID)) {
            ps.setString(1, statusCode);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw new OrderPersistenceException(
                            OrderProtocol.CODE_INTERNAL_ERROR, ERR_MISSING_STATUS
                    );
                }
                return rs.getInt(FIRST_COL);
            }
        }
    }

    private long insertOrderRow(Connection conn, NewOrderRecord order, int pendingStatusId)
            throws SQLException, OrderPersistenceException {
        try (PreparedStatement ps = conn.prepareStatement(
                SQL_INSERT_ORDER, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, order.getFolio());
            ps.setInt(2, order.getRequesterId());
            ps.setInt(3, pendingStatusId);
            ps.setBytes(4, order.getEncryptedAmount());
            ps.setBytes(5, order.getEncryptedBeneficiary());
            ps.setBytes(6, order.getEncryptedDescription());
            ps.setString(7, order.getRequestNonce());
            ps.setLong(8, order.getRequestTimestampMs());
            ps.setString(9, order.getCanonicalOrderHash());
            ps.setString(10, order.getRequesterSignature());
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (!keys.next()) {
                    throw new OrderPersistenceException(
                            OrderProtocol.CODE_INTERNAL_ERROR, ERR_NO_GENERATED_ID
                    );
                }
                return keys.getLong(FIRST_COL);
            }
        }
    }

    private void insertFileRows(Connection conn, long orderId, List<NewOrderFileRecord> files)
            throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(SQL_INSERT_ORDER_FILE)) {
            for (NewOrderFileRecord file : files) {
                ps.setLong(1, orderId);
                ps.setInt(2, file.getFileIndex());
                ps.setInt(3, file.getFileTypeId());
                ps.setBytes(4, file.getEncryptedFilename());
                ps.setInt(5, file.getSizeBytes());
                ps.setString(6, file.getSha256Hash());
                ps.setBytes(7, file.getEncryptedContent());
                ps.executeUpdate();
            }
        }
    }

    private List<StoredOrderFile> loadFiles(Connection conn, long orderId) throws SQLException {
        List<StoredOrderFile> list = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(SQL_FIND_FILES_BY_ORDER)) {
            ps.setLong(1, orderId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    list.add(new StoredOrderFile(
                            rs.getLong("file_id"),
                            rs.getInt("file_index"),
                            rs.getInt("file_type_id"),
                            rs.getString("mime_type"),
                            rs.getBytes("encrypted_filename"),
                            rs.getInt("size_bytes"),
                            rs.getString("sha256_hash"),
                            rs.getBytes("encrypted_content")
                    ));
                }
            }
        }
        return list;
    }

    private StoredOrderDecision loadDecision(Connection conn, long orderId) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(SQL_FIND_DECISION_BY_ORDER)) {
            ps.setLong(1, orderId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                Timestamp decidedAt = rs.getTimestamp("decided_at");
                return new StoredOrderDecision(
                        rs.getInt("authorizer_id"),
                        rs.getBytes("encrypted_comment"),
                        rs.getString("decision_nonce"),
                        rs.getLong("decision_timestamp_ms"),
                        rs.getString("authorizer_signature"),
                        decidedAt == null ? 0L : decidedAt.getTime()
                );
            }
        }
    }

    private static StoredOrder mapOrderRow(
            ResultSet rs,
            List<StoredOrderFile> files,
            StoredOrderDecision decision) throws SQLException {
        Timestamp createdAt = rs.getTimestamp("created_at");
        return new StoredOrder(
                rs.getLong("order_id"),
                rs.getString("folio"),
                rs.getInt("requester_id"),
                rs.getString("requester_username"),
                rs.getString("status_code"),
                rs.getBytes("encrypted_amount"),
                rs.getBytes("encrypted_beneficiary"),
                rs.getBytes("encrypted_description"),
                rs.getString("request_nonce"),
                rs.getLong("request_timestamp_ms"),
                rs.getString("canonical_order_hash"),
                rs.getString("requester_signature"),
                createdAt == null ? 0L : createdAt.getTime(),
                files,
                decision
        );
    }

    private static OrderPersistenceException translateSqlException(SQLException ex, String fallbackMsg) {
        String state = ex.getSQLState();
        String msg = ex.getMessage() == null ? "" : ex.getMessage();
        if (SQLSTATE_CUSTOM_TRIGGER.equals(state)) {
            if (msg.contains(MSG_TOKEN_SOD)) {
                return new OrderPersistenceException(OrderProtocol.CODE_SOD_VIOLATION, ERR_SOD_DB, ex);
            }
            if (msg.contains(MSG_TOKEN_RBAC)) {
                return new OrderPersistenceException(OrderProtocol.CODE_FORBIDDEN, ERR_RBAC_DB, ex);
            }
            return new OrderPersistenceException(OrderProtocol.CODE_BAD_REQUEST, ERR_ORDER_STATE_DB, ex);
        }
        if (state != null && state.startsWith(SQLSTATE_INTEGRITY_PREFIX)) {
            if (msg.toLowerCase().contains(MSG_TOKEN_NONCE)) {
                return new OrderPersistenceException(
                        OrderProtocol.CODE_REPLAY_DETECTED, ERR_DUPLICATE_NONCE, ex
                );
            }
            return new OrderPersistenceException(
                    OrderProtocol.CODE_BAD_REQUEST, ERR_DUPLICATE_ORDER, ex
            );
        }
        return new OrderPersistenceException(OrderProtocol.CODE_INTERNAL_ERROR, fallbackMsg, ex);
    }

    private static void rollbackQuietly(Connection conn) {
        if (conn != null) {
            try {
                conn.rollback();
            } catch (SQLException ignored) {
                // Ignore rollback errors on cleanup.
            }
        }
    }

    private static void closeQuietly(Connection conn) {
        if (conn != null) {
            try {
                conn.setAutoCommit(true);
                conn.close();
            } catch (SQLException ignored) {
                // Ignore close errors on cleanup.
            }
        }
    }
}
