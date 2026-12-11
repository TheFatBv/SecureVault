package securevault.server.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.OrderCanonicalUtil;
import securevault.common.net.AuditProtocol;
import securevault.common.net.OrderProtocol;
import securevault.server.db.AuditRepository;
import securevault.server.db.AuditStore;
import securevault.server.db.AuditStore.AuditLogRecord;
import securevault.server.db.AuditStore.AuditPersistenceException;
import securevault.server.domain.RoleName;
import securevault.server.security.TokenClaims;

/**
 * Forensic SHA-256 hash-chained audit service implementing {@link AuditEventHook}.
 * <p>
 * Canonical hash formula matches {@code sql/03_seed_data.sql} bit-for-bit:
 * {@code SHA256(event_id|timestamp_ms|COALESCE(user_id,'NULL')|event_type_id|result|source_ip|details|COALESCE(order_id,'NULL')|previous_hash)}
 */
public final class AuditService implements AuditEventHook {

    public static final String GENESIS_PREVIOUS_HASH =
            "0000000000000000000000000000000000000000000000000000000000000000";

    public static final String EVENT_LOGIN_SUCCESS = "LOGIN_SUCCESS";
    public static final String EVENT_LOGIN_FAILED = "LOGIN_FAILED";
    public static final String EVENT_MFA_SENT = "MFA_SENT";
    public static final String EVENT_LOGOUT = "LOGOUT";
    public static final String EVENT_TOKEN_INVALID = "TOKEN_INVALID";
    public static final String EVENT_AUDIT_VERIFIED = "AUDIT_VERIFIED";
    public static final String EVENT_TAMPERING_DETECTED = "TAMPERING_DETECTED";

    private static final String FIELD_SEP = "|";
    private static final String NULL_LITERAL = "NULL";
    private static final String DEFAULT_IP = "127.0.0.1";
    private static final String LOG_PREFIX = "[Core][Audit] ";
    private static final String ERR_RBAC_AUDITOR =
            "RBAC violation: only AUDITOR role can access forensic audit logs.";
    private static final String ERR_EMPTY_CHAIN =
            "ALERTA TAMPERING: la bitacora de seguridad no contiene registro genesis.";

    private final AuditStore auditStore;
    private final Map<String, Integer> eventTypeIds;
    private final Object appendLock = new Object();

    public AuditService(AuditStore auditStore) {
        this.auditStore = auditStore;
        Map<String, Integer> loaded;
        try {
            loaded = auditStore.loadEventTypeIdsByCode();
            if (loaded == null || loaded.isEmpty()) {
                loaded = AuditRepository.defaultEventTypes();
            }
        } catch (AuditPersistenceException ex) {
            loaded = AuditRepository.defaultEventTypes();
        }
        this.eventTypeIds = loaded;
    }

    /**
     * Appends a new SHA-256 hash-chained entry to {@code security_audit_log}.
     * Synchronized to guarantee strict monotonic {@code event_id} and unique {@code previous_hash}.
     */
    @Override
    public void recordEvent(
            String eventCode,
            Integer userId,
            String result,
            String sourceIp,
            String details,
            Long orderId) {
        synchronized (appendLock) {
            try {
                Integer typeId = eventTypeIds.get(eventCode);
                if (typeId == null) {
                    System.err.println(LOG_PREFIX + "Unknown audit event code skipped: " + eventCode);
                    return;
                }
                Optional<AuditLogRecord> lastOpt = auditStore.findLastRecord();
                long nextEventId = lastOpt.isPresent() ? lastOpt.get().getEventId() + 1L : 1L;
                String prevHash = lastOpt.isPresent()
                        ? lastOpt.get().getCurrentHash().toLowerCase(Locale.ROOT)
                        : GENESIS_PREVIOUS_HASH;

                long nowMs = System.currentTimeMillis();
                String safeIp = (sourceIp == null || sourceIp.trim().isEmpty()) ? DEFAULT_IP : sourceIp.trim();
                String safeDetails = (details == null || details.trim().isEmpty()) ? eventCode : details.trim();
                String safeResult = (result == null || result.trim().isEmpty()) ? RESULT_SUCCESS : result.trim();

                String currentHash = computeCanonicalHash(
                        nextEventId, nowMs, userId, typeId, safeResult, safeIp, safeDetails, orderId, prevHash
                );

                AuditLogRecord record = new AuditLogRecord(
                        nextEventId,
                        nowMs,
                        userId,
                        null,
                        typeId,
                        eventCode,
                        null,
                        safeResult,
                        safeIp,
                        safeDetails,
                        orderId,
                        prevHash,
                        currentHash
                );
                auditStore.appendRecord(record);
            } catch (Exception ex) {
                System.err.println(LOG_PREFIX + "Failed to record audit event " + eventCode + ": " + ex.getMessage());
            }
        }
    }

    public Map<String, Object> getAuditLogs(TokenClaims claims, int limit, int offset)
            throws OrderSecurityException {
        requireAuditor(claims);
        int safeLimit = limit < 1 ? AuditProtocol.DEFAULT_LIMIT : Math.min(limit, AuditProtocol.MAX_LIMIT);
        int safeOffset = Math.max(0, offset);

        try {
            List<AuditLogRecord> rows = auditStore.findRecentOrderedByEventIdDesc(safeLimit, safeOffset);
            List<Map<String, Object>> items = new ArrayList<>(rows.size());
            for (AuditLogRecord row : rows) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put(AuditProtocol.FIELD_EVENT_ID, row.getEventId());
                m.put(AuditProtocol.FIELD_TIMESTAMP_MS, row.getTimestampMs());
                m.put(AuditProtocol.FIELD_USER_ID, row.getUserId());
                m.put(AuditProtocol.FIELD_USERNAME, row.getUsername() == null ? "SYSTEM" : row.getUsername());
                m.put(AuditProtocol.FIELD_EVENT_TYPE_ID, row.getEventTypeId());
                m.put(AuditProtocol.FIELD_EVENT_TYPE_CODE, row.getEventTypeCode());
                m.put(AuditProtocol.FIELD_SEVERITY, row.getSeverity() == null ? "INFO" : row.getSeverity());
                m.put(AuditProtocol.FIELD_RESULT, row.getResult());
                m.put(AuditProtocol.FIELD_SOURCE_IP, row.getSourceIp());
                m.put(AuditProtocol.FIELD_DETAILS, row.getDetails());
                m.put(AuditProtocol.FIELD_ORDER_ID, row.getOrderId());
                m.put(AuditProtocol.FIELD_PREVIOUS_HASH, row.getPreviousHash());
                m.put(AuditProtocol.FIELD_CURRENT_HASH, row.getCurrentHash());
                items.add(m);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put(AuditProtocol.FIELD_LIMIT, safeLimit);
            out.put(AuditProtocol.FIELD_OFFSET, safeOffset);
            out.put(AuditProtocol.FIELD_EVENTS, items);
            return out;
        } catch (AuditPersistenceException ex) {
            throw new OrderSecurityException(
                    OrderProtocol.CODE_INTERNAL_ERROR, "Failed to query security audit logs.", ex
            );
        }
    }

    /**
     * Traverses the entire {@code security_audit_log} table in ascending {@code event_id} order
     * and cryptographically verifies every link and SHA-256 hash to detect DB tampering.
     */
    public Map<String, Object> verifyChain(TokenClaims claims, String sourceIp)
            throws OrderSecurityException {
        requireAuditor(claims);

        List<AuditLogRecord> allRows;
        try {
            allRows = auditStore.findAllOrderedByEventIdAsc();
        } catch (AuditPersistenceException ex) {
            throw new OrderSecurityException(
                    OrderProtocol.CODE_INTERNAL_ERROR, "Failed to read audit chain.", ex
            );
        }

        if (allRows.isEmpty()) {
            return buildVerifyResult(false, 0, null, ERR_EMPTY_CHAIN);
        }

        long expectedEventId = 1L;
        String expectedPrevHash = GENESIS_PREVIOUS_HASH;
        int checked = 0;

        for (AuditLogRecord row : allRows) {
            checked++;
            if (row.getEventId() != expectedEventId) {
                String reason = "ALERTA TAMPERING: secuencia rota (posible eliminacion de registro). Se esperaba event_id="
                        + expectedEventId + " pero se encontro event_id=" + row.getEventId();
                logTampering(claims, sourceIp, reason);
                return buildVerifyResult(false, checked, row.getEventId(), reason);
            }

            String actualPrevHash = safeLower(row.getPreviousHash());
            if (!constantTimeEquals(expectedPrevHash, actualPrevHash)) {
                String reason = "ALERTA TAMPERING: ruptura de enlace previous_hash en event_id=" + row.getEventId();
                logTampering(claims, sourceIp, reason);
                return buildVerifyResult(false, checked, row.getEventId(), reason);
            }

            String recomputedHash;
            try {
                recomputedHash = computeCanonicalHash(
                        row.getEventId(),
                        row.getTimestampMs(),
                        row.getUserId(),
                        row.getEventTypeId(),
                        row.getResult(),
                        row.getSourceIp(),
                        row.getDetails(),
                        row.getOrderId(),
                        actualPrevHash
                );
            } catch (CryptoException ex) {
                throw new OrderSecurityException(
                        OrderProtocol.CODE_INTERNAL_ERROR, "SHA-256 verification error.", ex
                );
            }

            String actualCurrentHash = safeLower(row.getCurrentHash());
            if (!constantTimeEquals(recomputedHash, actualCurrentHash)) {
                String reason = "ALERTA TAMPERING: alteracion detectada en datos del registro event_id="
                        + row.getEventId() + " (hash SHA-256 no coincide).";
                logTampering(claims, sourceIp, reason);
                return buildVerifyResult(false, checked, row.getEventId(), reason);
            }

            expectedEventId++;
            expectedPrevHash = actualCurrentHash;
        }

        String okMsg = "Auditoria criptografica exitosa: " + checked + " registros verificados sin alteraciones.";
        System.out.println(LOG_PREFIX + okMsg);
        recordEvent(EVENT_AUDIT_VERIFIED, claims.getUserId(), RESULT_SUCCESS, sourceIp, okMsg, null);
        return buildVerifyResult(true, checked, null, okMsg);
    }

    public static String computeCanonicalHash(
            long eventId,
            long timestampMs,
            Integer userId,
            int eventTypeId,
            String result,
            String sourceIp,
            String details,
            Long orderId,
            String previousHash) throws CryptoException {
        String canonical = eventId
                + FIELD_SEP + timestampMs
                + FIELD_SEP + (userId == null ? NULL_LITERAL : userId.toString())
                + FIELD_SEP + eventTypeId
                + FIELD_SEP + (result == null ? "" : result)
                + FIELD_SEP + (sourceIp == null ? "" : sourceIp)
                + FIELD_SEP + (details == null ? "" : details)
                + FIELD_SEP + (orderId == null ? NULL_LITERAL : orderId.toString())
                + FIELD_SEP + safeLower(previousHash);
        return OrderCanonicalUtil.sha256Hex(canonical);
    }

    private void logTampering(TokenClaims claims, String sourceIp, String reason) {
        System.err.println(LOG_PREFIX + reason);
        recordEvent(EVENT_TAMPERING_DETECTED, claims.getUserId(), RESULT_ALERT, sourceIp, reason, null);
    }

    private static Map<String, Object> buildVerifyResult(
            boolean valid, int totalChecked, Long tamperedEventId, String reason) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(AuditProtocol.FIELD_CHAIN_VALID, valid);
        out.put(AuditProtocol.FIELD_TOTAL_CHECKED, totalChecked);
        out.put(AuditProtocol.FIELD_TAMPERED_EVENT_ID, tamperedEventId);
        out.put(AuditProtocol.FIELD_REASON, reason);
        return out;
    }

    private static void requireAuditor(TokenClaims claims) throws OrderSecurityException {
        if (claims == null || claims.getUserId() < 1 || !RoleName.AUDITOR.equals(claims.getRole())) {
            throw new OrderSecurityException(OrderProtocol.CODE_FORBIDDEN, ERR_RBAC_AUDITOR);
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    private static String safeLower(String s) {
        return s == null ? "" : s.trim().toLowerCase(Locale.ROOT);
    }
}
