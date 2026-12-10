package securevault.proxy.net;

/**
 * Contrato para procesar una trama recibida desde un cliente y devolver la respuesta en bytes.
 */
public interface FrameHandler {

    byte[] handle(String clientIp, byte[] requestFrame) throws Exception;
}
