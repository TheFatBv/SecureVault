package securevault.proxy.net;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import securevault.common.net.FrameCodec;

/**
 * Manejador de conexión individual en el Proxy con timeout anti-Slowloris y lectura acotada.
 */
public final class ClientConnectionHandler implements Runnable {

    public static final int DEFAULT_SO_TIMEOUT_MS = 15_000;

    private static final int MIN_RESPONSE_LENGTH = 1;
    private static final String UNKNOWN_CLIENT_IP = "unknown";
    private static final String LOG_CONN_CLOSED = "[Proxy] Conexión cerrada/rechazada (%s): %s%n";
    private static final String LOG_FRAME_ERROR = "[Proxy] Error procesando trama (%s): %s%n";
    private static final byte[] GENERIC_ERROR_JSON =
            "{\"status\":\"ERROR\",\"code\":\"400_BAD_REQUEST\",\"message\":\"Trama inválida o no procesable.\"}"
                    .getBytes(StandardCharsets.UTF_8);

    private final Socket socket;
    private final int maxFrameBytes;
    private final FrameHandler frameHandler;

    public ClientConnectionHandler(Socket socket, int maxFrameBytes, FrameHandler frameHandler) {
        this.socket = socket;
        this.maxFrameBytes = maxFrameBytes;
        this.frameHandler = frameHandler;
    }

    @Override
    public void run() {
        String clientIp = socket.getInetAddress() != null
                ? socket.getInetAddress().getHostAddress()
                : UNKNOWN_CLIENT_IP;

        try {
            socket.setSoTimeout(DEFAULT_SO_TIMEOUT_MS);
            socket.setTcpNoDelay(true);

            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();

            byte[] requestFrame = FrameCodec.readFrame(in, maxFrameBytes);
            if (requestFrame == null) {
                return;
            }

            byte[] responseFrame = frameHandler.handle(clientIp, requestFrame);
            if (responseFrame != null && responseFrame.length >= MIN_RESPONSE_LENGTH) {
                FrameCodec.writeFrame(out, responseFrame, maxFrameBytes);
            }
        } catch (IOException ex) {
            System.err.printf(LOG_CONN_CLOSED, clientIp, ex.getMessage());
        } catch (Exception ex) {
            System.err.printf(LOG_FRAME_ERROR, clientIp, ex.getMessage());
            try {
                FrameCodec.writeFrame(socket.getOutputStream(), GENERIC_ERROR_JSON, maxFrameBytes);
            } catch (IOException ignored) {
                // Socket ya cerrado o no escribible.
            }
        } finally {
            closeQuietly(socket);
        }
    }

    private static void closeQuietly(Socket s) {
        try {
            if (s != null && !s.isClosed()) {
                s.close();
            }
        } catch (IOException ignored) {
            // Ignorar error al cerrar.
        }
    }
}
