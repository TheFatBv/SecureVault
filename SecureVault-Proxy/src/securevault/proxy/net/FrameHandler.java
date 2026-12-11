package securevault.proxy.net;

/**
 * Contract for processing an incoming client frame and returning response bytes.
 */
public interface FrameHandler {

    byte[] handle(String clientIp, byte[] requestFrame) throws Exception;
}
