package securevault.server.db;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Strictly append-only persistence contract for {@code security_audit_log}
 * (SELECT and INSERT only — no UPDATE or DELETE).
 */
public interface AuditStore {

    Map<String, Integer> loadEventTypeIdsByCode() throws AuditPersistenceException;

    Optional<AuditLogRecord> findLastRecord() throws AuditPersistenceException;

    void appendRecord(AuditLogRecord record) throws AuditPersistenceException;

    List<AuditLogRecord> findAllOrderedByEventIdAsc() throws AuditPersistenceException;

    List<AuditLogRecord> findRecentOrderedByEventIdDesc(int limit, int offset)
            throws AuditPersistenceException;

    final class AuditPersistenceException extends Exception {

        private static final long serialVersionUID = 1L;

        public AuditPersistenceException(String message, Throwable cause) {
            super(message, cause);
        }

        public AuditPersistenceException(String message) {
            super(message);
        }
    }

    final class AuditLogRecord {

        private final long eventId;
        private final long timestampMs;
        private final Integer userId;
        private final String username;
        private final int eventTypeId;
        private final String eventTypeCode;
        private final String severity;
        private final String result;
        private final String sourceIp;
        private final String details;
        private final Long orderId;
        private final String previousHash;
        private final String currentHash;

        public AuditLogRecord(
                long eventId,
                long timestampMs,
                Integer userId,
                String username,
                int eventTypeId,
                String eventTypeCode,
                String severity,
                String result,
                String sourceIp,
                String details,
                Long orderId,
                String previousHash,
                String currentHash) {
            this.eventId = eventId;
            this.timestampMs = timestampMs;
            this.userId = userId;
            this.username = username;
            this.eventTypeId = eventTypeId;
            this.eventTypeCode = eventTypeCode;
            this.severity = severity;
            this.result = result;
            this.sourceIp = sourceIp;
            this.details = details;
            this.orderId = orderId;
            this.previousHash = previousHash;
            this.currentHash = currentHash;
        }

        public long getEventId() { return eventId; }
        public long getTimestampMs() { return timestampMs; }
        public Integer getUserId() { return userId; }
        public String getUsername() { return username; }
        public int getEventTypeId() { return eventTypeId; }
        public String getEventTypeCode() { return eventTypeCode; }
        public String getSeverity() { return severity; }
        public String getResult() { return result; }
        public String getSourceIp() { return sourceIp; }
        public String getDetails() { return details; }
        public Long getOrderId() { return orderId; }
        public String getPreviousHash() { return previousHash; }
        public String getCurrentHash() { return currentHash; }
    }
}
