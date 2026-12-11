package securevault.server.service;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import securevault.common.net.AuditProtocol;
import securevault.common.net.M2mProtocol;
import securevault.common.net.OrderProtocol;
import securevault.server.security.TokenClaims;

/**
 * JSON protocol dispatcher for Day 6 forensic audit actions
 * ({@code AUDIT_GET_LOGS} and {@code AUDIT_VERIFY_CHAIN}).
 */
public final class AuditActionDispatcher {

    private static final String MSG_LOGS_LOADED = "Audit logs retrieved successfully.";
    private static final String MSG_CHAIN_VERIFIED = "Cryptographic SHA-256 chain audit completed.";
    private static final String ERR_UNSUPPORTED = "Unsupported audit action.";
    private static final String ERR_INTERNAL = "Internal server error while processing audit request.";

    private final AuditService auditService;

    public AuditActionDispatcher(AuditService auditService) {
        this.auditService = auditService;
    }

    public boolean supports(String action) {
        return AuditProtocol.ACTION_AUDIT_GET_LOGS.equals(action)
                || AuditProtocol.ACTION_AUDIT_VERIFY_CHAIN.equals(action);
    }

    public Map<String, Object> dispatch(
            String action,
            TokenClaims claims,
            String sourceIp,
            Map<String, Object> data) {
        try {
            Map<String, Object> safeData = data == null ? Collections.<String, Object>emptyMap() : data;
            if (AuditProtocol.ACTION_AUDIT_GET_LOGS.equals(action)) {
                int limit = optionalInt(safeData, AuditProtocol.FIELD_LIMIT, AuditProtocol.DEFAULT_LIMIT);
                int offset = optionalInt(safeData, AuditProtocol.FIELD_OFFSET, AuditProtocol.DEFAULT_OFFSET);
                return buildOk(MSG_LOGS_LOADED, auditService.getAuditLogs(claims, limit, offset));
            }
            if (AuditProtocol.ACTION_AUDIT_VERIFY_CHAIN.equals(action)) {
                return buildOk(MSG_CHAIN_VERIFIED, auditService.verifyChain(claims, sourceIp));
            }
            return buildError(OrderProtocol.CODE_BAD_REQUEST, ERR_UNSUPPORTED);
        } catch (OrderSecurityException ex) {
            return buildError(ex.getProtocolCode(), ex.getMessage());
        } catch (Exception ex) {
            System.err.println("[Core][Audit] Unexpected error: " + ex.getClass().getSimpleName());
            return buildError(OrderProtocol.CODE_INTERNAL_ERROR, ERR_INTERNAL);
        }
    }

    private static int optionalInt(Map<String, Object> data, String key, int defaultValue) {
        Object val = data.get(key);
        return val instanceof Number ? ((Number) val).intValue() : defaultValue;
    }

    private static Map<String, Object> buildOk(String message, Map<String, Object> data) {
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put(M2mProtocol.FIELD_STATUS, M2mProtocol.STATUS_OK);
        resp.put(M2mProtocol.FIELD_CODE, OrderProtocol.CODE_OK);
        resp.put(M2mProtocol.FIELD_MESSAGE, message);
        resp.put(M2mProtocol.FIELD_TIMESTAMP_MS, System.currentTimeMillis());
        resp.put(M2mProtocol.FIELD_DATA, data);
        return resp;
    }

    private static Map<String, Object> buildError(String code, String message) {
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put(M2mProtocol.FIELD_STATUS, M2mProtocol.STATUS_ERROR);
        resp.put(M2mProtocol.FIELD_CODE, code);
        resp.put(M2mProtocol.FIELD_MESSAGE, message);
        resp.put(M2mProtocol.FIELD_TIMESTAMP_MS, System.currentTimeMillis());
        resp.put(M2mProtocol.FIELD_DATA, Collections.<String, Object>emptyMap());
        return resp;
    }
}
