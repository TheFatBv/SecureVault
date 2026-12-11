package securevault.server.service;

/**
 * Controlled security/business exception carrying a frozen protocol error code.
 * Never exposes internal SQL messages or stack traces to clients.
 */
public final class OrderSecurityException extends Exception {

    private static final long serialVersionUID = 1L;

    private final String protocolCode;

    public OrderSecurityException(String protocolCode, String safeMessage) {
        super(safeMessage);
        this.protocolCode = protocolCode;
    }

    public OrderSecurityException(String protocolCode, String safeMessage, Throwable cause) {
        super(safeMessage, cause);
        this.protocolCode = protocolCode;
    }

    public String getProtocolCode() {
        return protocolCode;
    }
}
