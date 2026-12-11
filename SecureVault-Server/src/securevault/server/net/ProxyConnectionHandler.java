package securevault.server.net;

import java.io.IOException;
import java.net.Socket;
import securevault.common.net.FrameCodec;
import securevault.server.security.M2mAuthenticator;

/**
 * Handles an incoming Core connection: reads a bounded frame, requires a valid M2M HMAC,
 * and closes the socket immediately if M2M verification fails.
 */
public final class ProxyConnectionHandler implements Runnable {

    private static final int DEFAULT_SO_TIMEOUT_MS = 15_000;
    private static final String UNKNOWN_REMOTE_IP = "unknown";
    private static final String LOG_M2M_REJECTED = "[Core] M2M frame rejected from %s: %s%n";
    private static final String LOG_CONN_ERROR = "[Core] Connection error from %s: %s%n";

    private final Socket socket;
    private final M2mAuthenticator m2mAuth;
    private final CoreRequestHandler requestHandler;
    private final int maxM2mFrameBytes;

    public ProxyConnectionHandler(
            Socket socket,
            M2mAuthenticator m2mAuth,
            CoreRequestHandler requestHandler,
            int maxM2mFrameBytes) {
        this.socket = socket;
        this.m2mAuth = m2mAuth;
        this.requestHandler = requestHandler;
        this.maxM2mFrameBytes = maxM2mFrameBytes;
    }

    @Override
    public void run() {
        String remoteIp = socket.getInetAddress() != null
                ? socket.getInetAddress().getHostAddress()
                : UNKNOWN_REMOTE_IP;
        try {
            socket.setSoTimeout(DEFAULT_SO_TIMEOUT_MS);
            socket.setTcpNoDelay(true);

            byte[] rawM2m = FrameCodec.readFrame(socket.getInputStream(), maxM2mFrameBytes);
            if (rawM2m == null) {
                return;
            }

            // If accessKeyId, timestamp, nonce, or HMAC fails, throws and closes without responding.
            M2mAuthenticator.VerifiedM2mRequest verified = m2mAuth.verifyAndExtract(rawM2m);

            byte[] clientResponse = requestHandler.handle(
                    verified.getClientIp(),
                    verified.getClientFrameBytes()
            );
            byte[] signedM2mResponse = m2mAuth.buildSignedResponse(clientResponse);
            FrameCodec.writeFrame(socket.getOutputStream(), signedM2mResponse, maxM2mFrameBytes);
        } catch (SecurityException | IllegalArgumentException ex) {
            System.err.printf(LOG_M2M_REJECTED, remoteIp, ex.getMessage());
        } catch (Exception ex) {
            System.err.printf(LOG_CONN_ERROR, remoteIp, ex.getMessage());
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
            // Ignore close errors.
        }
    }
}
