package securevault.client.net;

import java.util.Arrays;
import java.util.Map;
import securevault.client.security.ClientSession;
import securevault.common.net.OrderCreateRequest;
import securevault.common.net.OrderProtocol;

/**
 * {@link OrderSubmissionGateway} backed by Day 4's {@link HybridTransportClient}
 * and active {@link ClientSession} (wiping copied token chars immediately after send).
 */
public final class HybridOrderSubmissionGateway implements OrderSubmissionGateway {

    private static final char WIPE_CHAR = '\0';

    private final HybridTransportClient transport;
    private final ClientSession session;

    public HybridOrderSubmissionGateway(HybridTransportClient transport, ClientSession session) {
        this.transport = transport;
        this.session = session;
    }

    @Override
    public OrderSubmissionResult submitOrderCreate(
            String requestNonce,
            long requestTimestampMs,
            OrderCreateRequest request) throws Exception {
        char[] tokenChars = session.copyTokenChars();
        try {
            ClientResponse resp = transport.sendStructured(
                    OrderProtocol.ACTION_ORDER_CREATE,
                    tokenChars,
                    requestTimestampMs,
                    requestNonce,
                    request.toMap()
            );
            Map<String, Object> data = resp.getData();
            Object rawId = data.get(OrderProtocol.FIELD_ORDER_ID);
            Long orderId = rawId instanceof Number ? Long.valueOf(((Number) rawId).longValue()) : null;
            Object rawFolio = data.get(OrderProtocol.FIELD_FOLIO);
            String folio = rawFolio instanceof String ? (String) rawFolio : request.getFolio();
            return new OrderSubmissionResult(
                    resp.isSuccess(),
                    resp.getCode(),
                    resp.getMessage(),
                    orderId,
                    folio
            );
        } finally {
            Arrays.fill(tokenChars, WIPE_CHAR);
        }
    }
}
