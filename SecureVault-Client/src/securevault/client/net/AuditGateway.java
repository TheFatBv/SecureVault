package securevault.client.net;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import securevault.client.security.ClientSession;
import securevault.common.net.AuditProtocol;

/**
 * Encrypted hybrid gateway for Auditor operations:
 * {@code AUDIT_GET_LOGS} and {@code AUDIT_VERIFY_CHAIN}.
 */
public final class AuditGateway {

    private static final char WIPE_CHAR = '\0';

    private final HybridTransportClient transport;
    private final ClientSession session;

    public AuditGateway(HybridTransportClient transport, ClientSession session) {
        this.transport = transport;
        this.session = session;
    }

    public ClientResponse getAuditLogs(int limit, int offset) throws Exception {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put(AuditProtocol.FIELD_LIMIT, limit);
        data.put(AuditProtocol.FIELD_OFFSET, offset);
        return sendWithSession(AuditProtocol.ACTION_AUDIT_GET_LOGS, data);
    }

    public ClientResponse verifyAuditChain() throws Exception {
        return sendWithSession(
                AuditProtocol.ACTION_AUDIT_VERIFY_CHAIN,
                Collections.<String, Object>emptyMap()
        );
    }

    private ClientResponse sendWithSession(String action, Map<String, Object> data) throws Exception {
        char[] tokenChars = session.copyTokenChars();
        try {
            return transport.sendStructured(
                    action, tokenChars, System.currentTimeMillis(), UUID.randomUUID().toString(), data
            );
        } finally {
            Arrays.fill(tokenChars, WIPE_CHAR);
        }
    }
}
