package securevault.server;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import securevault.common.net.AuditProtocol;
import securevault.common.net.M2mProtocol;
import securevault.common.net.OrderProtocol;
import securevault.server.db.AuditRepository;
import securevault.server.db.AuditStore;
import securevault.server.domain.RoleName;
import securevault.server.security.TokenClaims;
import securevault.server.service.AuditActionDispatcher;
import securevault.server.service.AuditEventHook;
import securevault.server.service.AuditService;

/**
 * Day 6 security test suite for SHA-256 hash-chained {@code security_audit_log}:
 * - Genesis compatibility with {@code sql/03_seed_data.sql}
 * - Chained event appending and intact verification ({@code chainValid == true})
 * - Proof 2 Tampering detection: manual field edit in DB -> {@code chainValid == false} + exact {@code tamperedEventId}
 * - Deleted middle-row sequence break detection
 * - RBAC enforcement blocking non-AUDITOR roles ({@code 403_FORBIDDEN})
 */
public final class AuditHashChainTest {

    private static final String LOOPBACK = "127.0.0.1";

    private AuditHashChainTest() {
    }

    public static void main(String[] args) throws Exception {
        testIntactChainAndRbac();
        testTamperingFieldModificationDetected();
        testTamperingRowDeletionDetected();
        System.out.println("[TEST OK] AuditHashChainTest (cadena SHA-256, deteccion de Tampering y RBAC Auditor) paso.");
    }

    private static void testIntactChainAndRbac() throws Exception {
        InMemoryAuditStore store = new InMemoryAuditStore();
        seedGenesisRow(store);

        AuditService service = new AuditService(store);
        AuditActionDispatcher dispatcher = new AuditActionDispatcher(service);

        service.recordEvent(AuditService.EVENT_LOGIN_SUCCESS, 1, AuditEventHook.RESULT_SUCCESS,
                LOOPBACK, "Operator logged in", null);
        service.recordEvent(AuditEventHook.EVENT_ORDER_CREATED, 1, AuditEventHook.RESULT_SUCCESS,
                LOOPBACK, "Order ORD-2026-000001 created", 1L);

        TokenClaims auditorClaims = new TokenClaims("jti-aud", 3, "auditor1", RoleName.AUDITOR, 1000L, 9999999999L);
        TokenClaims operatorClaims = new TokenClaims("jti-op", 1, "operator1", RoleName.OPERATOR, 1000L, 9999999999L);

        // RBAC: Operator cannot access audit logs or verify chain
        Map<String, Object> denied = dispatcher.dispatch(
                AuditProtocol.ACTION_AUDIT_VERIFY_CHAIN, operatorClaims, LOOPBACK, Collections.<String, Object>emptyMap()
        );
        assertEquals(OrderProtocol.CODE_FORBIDDEN, denied.get(M2mProtocol.FIELD_CODE),
                "OPERATOR must be blocked from AUDIT_VERIFY_CHAIN.");

        // Auditor retrieves logs
        Map<String, Object> logsResp = dispatcher.dispatch(
                AuditProtocol.ACTION_AUDIT_GET_LOGS, auditorClaims, LOOPBACK, Collections.<String, Object>emptyMap()
        );
        assertEquals(OrderProtocol.CODE_OK, logsResp.get(M2mProtocol.FIELD_CODE), "AUDITOR can read audit logs.");

        // Auditor verifies intact chain
        Map<String, Object> verifyResp = dispatcher.dispatch(
                AuditProtocol.ACTION_AUDIT_VERIFY_CHAIN, auditorClaims, LOOPBACK, Collections.<String, Object>emptyMap()
        );
        assertEquals(OrderProtocol.CODE_OK, verifyResp.get(M2mProtocol.FIELD_CODE), "AUDIT_VERIFY_CHAIN ok.");
        @SuppressWarnings("unchecked")
        Map<String, Object> verifyData = (Map<String, Object>) verifyResp.get(M2mProtocol.FIELD_DATA);
        assertEquals(Boolean.TRUE, verifyData.get(AuditProtocol.FIELD_CHAIN_VALID),
                "Intact SHA-256 chain must verify as valid.");
        assertEquals(3, verifyData.get(AuditProtocol.FIELD_TOTAL_CHECKED),
                "All 3 chained rows checked.");
    }

    private static void testTamperingFieldModificationDetected() throws Exception {
        InMemoryAuditStore store = new InMemoryAuditStore();
        seedGenesisRow(store);

        AuditService service = new AuditService(store);
        service.recordEvent(AuditService.EVENT_LOGIN_SUCCESS, 1, AuditEventHook.RESULT_SUCCESS,
                LOOPBACK, "Operator logged in", null);
        service.recordEvent(AuditEventHook.EVENT_ORDER_CREATED, 1, AuditEventHook.RESULT_SUCCESS,
                LOOPBACK, "Order ORD-2026-000001 created", 1L);

        // Simulate Proof 2 (Tampering): root attacker alters 'details' on event_id=2 directly in MySQL
        AuditStore.AuditLogRecord original = store.records.get(1);
        store.records.set(1, new AuditStore.AuditLogRecord(
                original.getEventId(),
                original.getTimestampMs(),
                original.getUserId(),
                original.getUsername(),
                original.getEventTypeId(),
                original.getEventTypeCode(),
                original.getSeverity(),
                original.getResult(),
                original.getSourceIp(),
                "TAMPERED_BY_ATTACKER_IN_MYSQL",
                original.getOrderId(),
                original.getPreviousHash(),
                original.getCurrentHash()
        ));

        TokenClaims auditorClaims = new TokenClaims("jti-aud", 3, "auditor1", RoleName.AUDITOR, 1000L, 9999999999L);
        Map<String, Object> result = service.verifyChain(auditorClaims, LOOPBACK);
        assertEquals(Boolean.FALSE, result.get(AuditProtocol.FIELD_CHAIN_VALID),
                "Tampered DB record must break SHA-256 chain.");
        assertEquals(Long.valueOf(2L), result.get(AuditProtocol.FIELD_TAMPERED_EVENT_ID),
                "Tampered event_id=2 must be pinpointed accurately.");
    }

    private static void testTamperingRowDeletionDetected() throws Exception {
        InMemoryAuditStore store = new InMemoryAuditStore();
        seedGenesisRow(store);

        AuditService service = new AuditService(store);
        service.recordEvent(AuditService.EVENT_LOGIN_SUCCESS, 1, AuditEventHook.RESULT_SUCCESS,
                LOOPBACK, "Event 2", null);
        service.recordEvent(AuditService.EVENT_LOGOUT, 1, AuditEventHook.RESULT_SUCCESS,
                LOOPBACK, "Event 3", null);

        // Attacker deletes event_id=2 from MySQL
        store.records.remove(1);

        TokenClaims auditorClaims = new TokenClaims("jti-aud", 3, "auditor1", RoleName.AUDITOR, 1000L, 9999999999L);
        Map<String, Object> result = service.verifyChain(auditorClaims, LOOPBACK);
        assertEquals(Boolean.FALSE, result.get(AuditProtocol.FIELD_CHAIN_VALID),
                "Deleted row must be caught as sequence/chain break.");
        assertEquals(Long.valueOf(3L), result.get(AuditProtocol.FIELD_TAMPERED_EVENT_ID),
                "Gap at event_id=3 must be flagged.");
    }

    private static void seedGenesisRow(InMemoryAuditStore store) throws Exception {
        long ts = 1765238400000L;
        String details = "SecureVault database schema and genesis audit chain initialized";
        String hash = AuditService.computeCanonicalHash(
                1L, ts, null, 1, "SUCCESS", LOOPBACK, details, null, AuditService.GENESIS_PREVIOUS_HASH
        );
        store.appendRecord(new AuditStore.AuditLogRecord(
                1L, ts, null, "SYSTEM", 1, "SYSTEM_GENESIS", "INFO",
                "SUCCESS", LOOPBACK, details, null, AuditService.GENESIS_PREVIOUS_HASH, hash
        ));
    }

    private static void assertEquals(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(msg + " | expected=" + expected + ", actual=" + actual);
        }
    }

    private static final class InMemoryAuditStore implements AuditStore {
        final List<AuditLogRecord> records = new ArrayList<>();

        @Override
        public Map<String, Integer> loadEventTypeIdsByCode() {
            return AuditRepository.defaultEventTypes();
        }

        @Override
        public Optional<AuditLogRecord> findLastRecord() {
            return records.isEmpty() ? Optional.<AuditLogRecord>empty() : Optional.of(records.get(records.size() - 1));
        }

        @Override
        public void appendRecord(AuditLogRecord record) {
            records.add(record);
        }

        @Override
        public List<AuditLogRecord> findAllOrderedByEventIdAsc() {
            return new ArrayList<>(records);
        }

        @Override
        public List<AuditLogRecord> findRecentOrderedByEventIdDesc(int limit, int offset) {
            List<AuditLogRecord> copy = new ArrayList<>(records);
            Collections.reverse(copy);
            if (offset >= copy.size()) {
                return Collections.emptyList();
            }
            return copy.subList(offset, Math.min(copy.size(), offset + limit));
        }
    }
}
