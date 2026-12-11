package securevault.client.net;

import securevault.common.net.OrderCreateRequest;

/**
 * Network submission contract used by the Operator JavaFX view to send signed
 * {@code ORDER_CREATE} payloads through the Proxy/Core hybrid encrypted channel.
 */
public interface OrderSubmissionGateway {

    OrderSubmissionResult submitOrderCreate(
            String requestNonce,
            long requestTimestampMs,
            OrderCreateRequest request) throws Exception;

    final class OrderSubmissionResult {

        private final boolean ok;
        private final String code;
        private final String message;
        private final Long orderId;
        private final String folio;

        public OrderSubmissionResult(
                boolean ok,
                String code,
                String message,
                Long orderId,
                String folio) {
            this.ok = ok;
            this.code = code;
            this.message = message;
            this.orderId = orderId;
            this.folio = folio;
        }

        public boolean isOk() {
            return ok;
        }

        public String getCode() {
            return code;
        }

        public String getMessage() {
            return message;
        }

        public Long getOrderId() {
            return orderId;
        }

        public String getFolio() {
            return folio;
        }
    }
}
