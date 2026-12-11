package securevault.server.service;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import securevault.common.net.M2mProtocol;
import securevault.common.net.OrderCreateRequest;
import securevault.common.net.OrderDecisionRequest;
import securevault.common.net.OrderProtocol;
import securevault.common.util.MiniJson;
import securevault.server.security.TokenClaims;

/**
 * JSON protocol dispatcher for Day 5 order actions ({@code ORDER_CREATE},
 * {@code ORDER_LIST_PENDING}, {@code ORDER_GET_DETAIL}, {@code ORDER_DECIDE}).
 * Designed to plug directly into the Day 4 Core hybrid request router.
 */
public final class OrderActionDispatcher {

    private static final String MSG_ORDER_CREATED = "Order verified, encrypted, and stored successfully.";
    private static final String MSG_ORDERS_LISTED = "Pending orders retrieved successfully.";
    private static final String MSG_ORDER_DETAIL = "Order detail retrieved and signature checked.";
    private static final String MSG_ORDER_DECIDED = "Order decision verified and recorded with non-repudiation.";
    private static final String ERR_UNSUPPORTED_ACTION = "Unsupported order action.";
    private static final String ERR_MISSING_DATA = "Request 'data' object is required.";
    private static final String ERR_INTERNAL = "Internal server error while processing order request.";

    private final OrderService orderService;

    public OrderActionDispatcher(OrderService orderService) {
        this.orderService = orderService;
    }

    public boolean supports(String action) {
        return OrderProtocol.ACTION_ORDER_CREATE.equals(action)
                || OrderProtocol.ACTION_ORDER_LIST_PENDING.equals(action)
                || OrderProtocol.ACTION_ORDER_GET_DETAIL.equals(action)
                || OrderProtocol.ACTION_ORDER_DECIDE.equals(action);
    }

    public Map<String, Object> dispatch(
            String action,
            TokenClaims claims,
            String sourceIp,
            String nonce,
            long timestampMs,
            Map<String, Object> data) {
        try {
            if (data == null) {
                return buildError(OrderProtocol.CODE_BAD_REQUEST, ERR_MISSING_DATA);
            }
            if (OrderProtocol.ACTION_ORDER_CREATE.equals(action)) {
                OrderCreateRequest req = OrderCreateRequest.fromMap(data);
                Map<String, Object> out = orderService.createOrder(
                        claims, sourceIp, nonce, timestampMs, req
                );
                return buildOk(MSG_ORDER_CREATED, out);
            }
            if (OrderProtocol.ACTION_ORDER_LIST_PENDING.equals(action)) {
                int page = optionalInt(data, OrderProtocol.FIELD_PAGE, OrderProtocol.DEFAULT_PAGE);
                int pageSize = optionalInt(data, OrderProtocol.FIELD_PAGE_SIZE, OrderProtocol.DEFAULT_PAGE_SIZE);
                Map<String, Object> out = orderService.listPendingOrders(claims, page, pageSize);
                return buildOk(MSG_ORDERS_LISTED, out);
            }
            if (OrderProtocol.ACTION_ORDER_GET_DETAIL.equals(action)) {
                long orderId = MiniJson.requireLong(data, OrderProtocol.FIELD_ORDER_ID);
                Map<String, Object> out = orderService.getOrderDetail(claims, orderId);
                return buildOk(MSG_ORDER_DETAIL, out);
            }
            if (OrderProtocol.ACTION_ORDER_DECIDE.equals(action)) {
                OrderDecisionRequest req = OrderDecisionRequest.fromMap(data);
                Map<String, Object> out = orderService.decideOrder(
                        claims, sourceIp, nonce, timestampMs, req
                );
                return buildOk(MSG_ORDER_DECIDED, out);
            }
            return buildError(OrderProtocol.CODE_BAD_REQUEST, ERR_UNSUPPORTED_ACTION);
        } catch (IllegalArgumentException ex) {
            return buildError(OrderProtocol.CODE_BAD_REQUEST, ex.getMessage());
        } catch (OrderSecurityException ex) {
            return buildError(ex.getProtocolCode(), ex.getMessage());
        } catch (Exception ex) {
            System.err.println("[Core][Orders] Unexpected error: " + ex.getClass().getSimpleName());
            return buildError(OrderProtocol.CODE_INTERNAL_ERROR, ERR_INTERNAL);
        }
    }

    private static int optionalInt(Map<String, Object> data, String key, int defaultValue) {
        Object val = data.get(key);
        if (val instanceof Number) {
            return ((Number) val).intValue();
        }
        return defaultValue;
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
