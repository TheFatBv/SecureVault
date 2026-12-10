package securevault.proxy.net;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import securevault.common.net.FrameCodec;
import securevault.proxy.security.IpRateLimiter;

/**
 * Manejador de conexión individual en el Proxy con timeout anti-Slowloris y lectura acotada.
 */
public final class ClientConnectionHandler implements Runnable {

    public static final int DEFAULT_SO_TIMEOUT_MS = 15_000;

    private static final int MIN_RESPONSE_LENGTH = 1;
    private static final String UNKNOWN_CLIENT_IP = "unknown";
    private static final String LOG_CONN_CLOSED = "[Proxy] Conexión cerrada/rechazada (%s): %s%n";
    private static final String LOG_FRAME_ERROR = "[Proxy] Error procesando trama (%s): %s%n";
    private static final String LOG_RATE_LIMIT = "[Proxy] Rate limit excedido para %s%n";
    private static final byte[] GENERIC_ERROR_JSON =
            "{\"status\":\"ERROR\",\"code\":\"400_BAD_REQUEST\",\"message\":\"Trama inválida o no procesable.\"}"
                    .getBytes(StandardCharsets.UTF_8);
    private static final byte[] RATE_LIMIT_JSON =
            "{\"status\":\"ERROR\",\"code\":\"429_RATE_LIMIT\",\"message\":\"Demasiadas solicitudes. Intente más tarde.\"}"
                    .getBytes(StandardCharsets.UTF_8);

    private final Socket socket;
    private final int maxFrameBytes;
    private final FrameHandler frameHandler;
    private final IpRateLimiter rateLimiter;

    public ClientConnectionHandler(Socket socket, int maxFrameBytes, FrameHandler frameHandler) {
        this(socket, maxFrameBytes, frameHandler, null);
    }

    public ClientConnectionHandler(
            Socket socket,
            int maxFrameBytes,
            FrameHandler frameHandler,
            IpRateLimiter rateLimiter) {
        this.socket = socket;
        this.maxFrameBytes = maxFrameBytes;
        this.frameHandler = frameHandler;
        this.rateLimiter = rateLimiter;
    }

    @Override
    public void run() {
        String clientIp = socket.getInetAddress() != null
                ? socket.getInetAddress().getHostAddress()
                : UNKNOWN_CLIENT_IP;

        try {
            socket.setSoTimeout(DEFAULT_SO_TIMEOUT_MS);
            socket.setTcpNoDelay(true);

            if (rateLimiter != null && !rateLimiter.tryAcquire(clientIp)) {
                System.err.printf(LOG_RATE_LIMIT, clientIp);
                FrameCodec.writeFrame(socket.getOutputStream(), RATE_LIMIT_JSON, maxFrameBytes);
                return;
            }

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
