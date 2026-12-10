package securevault.server.net;

/**
 * Contrato de despacho de tramas de cliente ya autenticadas por M2M en el Core.
 */
public interface CoreRequestHandler {

    byte[] handle(String clientIp, byte[] clientFrameBytes) throws Exception;
}
