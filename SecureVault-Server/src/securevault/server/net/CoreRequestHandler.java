package securevault.server.net;

/**
 * Dispatch contract for M2M-authenticated client frames in the Core server.
 */
public interface CoreRequestHandler {

    byte[] handle(String clientIp, byte[] clientFrameBytes) throws Exception;
}
