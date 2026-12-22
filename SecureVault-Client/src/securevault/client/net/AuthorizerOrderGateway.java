package securevault.client.net;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import securevault.client.security.ClientSession;
import securevault.common.net.AuditProtocol;
import securevault.common.net.OrderDecisionRequest;
import securevault.common.net.OrderProtocol;
import securevault.common.security.ReadOnceChars;

/**
 * Encrypted hybrid gateway for Authorizer operations:
 * {@code ORDER_LIST_PENDING}, {@code ORDER_GET_DETAIL},
 * {@code AUTH_REQUEST_STEP_UP_MFA}, and {@code ORDER_DECIDE}.
 */
public final class AuthorizerOrderGateway {

    private static final char WIPE_CHAR = '\0';

    private final HybridTransportClient transport;
    private final ClientSession session;

    public AuthorizerOrderGateway(HybridTransportClient transport, ClientSession session) {
        this.transport = transport;
        this.session = session;
    }

    public ClientResponse listPendingOrders(int page, int pageSize) throws Exception {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put(OrderProtocol.FIELD_PAGE, page);
        data.put(OrderProtocol.FIELD_PAGE_SIZE, pageSize);
        return sendWithSession(OrderProtocol.ACTION_ORDER_LIST_PENDING,
                System.currentTimeMillis(), UUID.randomUUID().toString(), data);
    }

    public ClientResponse getOrderDetail(long orderId) throws Exception {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put(OrderProtocol.FIELD_ORDER_ID, orderId);
        return sendWithSession(OrderProtocol.ACTION_ORDER_GET_DETAIL,
                System.currentTimeMillis(), UUID.randomUUID().toString(), data);
    }

    public ClientResponse requestStepUpMfa() throws Exception {
        return sendWithSession(AuditProtocol.ACTION_AUTH_REQUEST_STEP_UP_MFA,
                System.currentTimeMillis(), UUID.randomUUID().toString(),
                Collections.<String, Object>emptyMap());
    }

    public ClientResponse decideOrder(
            String decisionNonce,
            long decisionTimestampMs,
            OrderDecisionRequest request) throws Exception {
        return sendWithSession(OrderProtocol.ACTION_ORDER_DECIDE,
                decisionTimestampMs, decisionNonce, request.toMap());
    }

    public ClientResponse decideOrder(
            String decisionNonce,
            long decisionTimestampMs,
            OrderDecisionRequest request,
            ReadOnceChars otpContainer) throws Exception {
        char[] tokenChars = session.copyTokenChars();
        try {
            return transport.sendStructuredWithSecrets(
                    OrderProtocol.ACTION_ORDER_DECIDE,
                    tokenChars,
                    decisionTimestampMs,
                    decisionNonce,
                    request.toMapWithoutOtp(),
                    Collections.singletonMap(OrderProtocol.FIELD_OTP_CODE, otpContainer)
            );
        } finally {
            Arrays.fill(tokenChars, WIPE_CHAR);
        }
    }

    private ClientResponse sendWithSession(
            String action, long timestampMs, String nonce, Map<String, Object> data) throws Exception {
        char[] tokenChars = session.copyTokenChars();
        try {
            return transport.sendStructured(action, tokenChars, timestampMs, nonce, data);
        } finally {
            Arrays.fill(tokenChars, WIPE_CHAR);
        }
    }
}
