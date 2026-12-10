package securevault.proxy;

import java.io.FileInputStream;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import securevault.common.net.FrameCodec;
import securevault.proxy.net.ClientConnectionHandler;
import securevault.proxy.net.FrameHandler;

/**
 * Punto de entrada del Proxy / WAF perimetral SecureVault.
 * Soporta TLS 1.2 configurable por variables de entorno y pool de hilos acotado anti-DoS.
 */
public class SecureVaultProxy {

    private static final String ENV_PROXY_PORT = "SECUREVAULT_PROXY_PORT";
    private static final String ENV_TLS_ENABLED = "SECUREVAULT_TLS_ENABLED";
    private static final String ENV_TLS_KEYSTORE_PATH = "SECUREVAULT_TLS_KEYSTORE_PATH";
    private static final String ENV_TLS_KEYSTORE_PASS = "SECUREVAULT_TLS_KEYSTORE_PASS";

    private static final int DEFAULT_PORT = 8443;
    private static final int MIN_PORT = 1;
    private static final int MAX_PORT = 65535;
    private static final int CORE_THREADS = 8;
    private static final int MAX_THREADS = 32;
    private static final long KEEP_ALIVE_SECONDS = 60L;
    private static final int QUEUE_CAPACITY = 128;

    private static final String KEYSTORE_TYPE_JKS = "JKS";
    private static final String TLS_PROTOCOL_V12 = "TLSv1.2";
    private static final char WIPE_CHAR = '\0';
    private static final String SHUTDOWN_THREAD_NAME = "proxy-shutdown";

    private static final String LOG_LISTENING = "[Proxy] Escuchando en puerto %d (TLS=%s)%n";
    private static final String LOG_TLS_DISABLED_WARN = "[Proxy] ADVERTENCIA: TLS deshabilitado (modo prueba Día 2).";
    private static final String LOG_POOL_SATURATED = "[Proxy] Pool saturado, rechazando conexión.";
    private static final String LOG_ACCEPT_ERROR = "[Proxy] Error en accept(): ";
    private static final String LOG_FRAME_RECEIVED = "[Proxy] Trama recibida de %s (%d bytes).%n";
    private static final String ERR_MISSING_TLS_ENV = "Faltan SECUREVAULT_TLS_KEYSTORE_PATH o SECUREVAULT_TLS_KEYSTORE_PASS.";
    private static final String ERR_INVALID_PORT = "Puerto fuera de rango válido: ";
    private static final String DAY2_ACK_JSON = "{\"status\":\"OK\",\"code\":\"200_OK\",\"message\":\"Proxy activo (pendiente M2M Día 3)\"}";

    private final int port;
    private final boolean tlsEnabled;
    private final FrameHandler frameHandler;
    private volatile boolean running;
    private ServerSocket serverSocket;

    public SecureVaultProxy(int port, boolean tlsEnabled, FrameHandler frameHandler) {
        this.port = port;
        this.tlsEnabled = tlsEnabled;
        this.frameHandler = frameHandler;
    }

    public void start() throws IOException, GeneralSecurityException {
        final ExecutorService pool = new ThreadPoolExecutor(
                CORE_THREADS,
                MAX_THREADS,
                KEEP_ALIVE_SECONDS,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<Runnable>(QUEUE_CAPACITY),
                new ThreadPoolExecutor.AbortPolicy()
        );

        this.serverSocket = createServerSocket();
        this.running = true;

        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override
            public void run() {
                stop(pool);
            }
        }, SHUTDOWN_THREAD_NAME));

        System.out.printf(LOG_LISTENING, port, tlsEnabled);

        while (running) {
            try {
                Socket clientSocket = serverSocket.accept();
                try {
                    pool.execute(new ClientConnectionHandler(
                            clientSocket,
                            FrameCodec.DEFAULT_MAX_CLIENT_FRAME_BYTES,
                            frameHandler
                    ));
                } catch (RejectedExecutionException rex) {
                    System.err.println(LOG_POOL_SATURATED);
                    clientSocket.close();
                }
            } catch (IOException ex) {
                if (running) {
                    System.err.println(LOG_ACCEPT_ERROR + ex.getMessage());
                }
            }
        }
    }

    private ServerSocket createServerSocket() throws IOException, GeneralSecurityException {
        if (!tlsEnabled) {
            System.out.println(LOG_TLS_DISABLED_WARN);
            return new ServerSocket(port);
        }

        String ksPath = System.getenv(ENV_TLS_KEYSTORE_PATH);
        String ksPassEnv = System.getenv(ENV_TLS_KEYSTORE_PASS);
        if (ksPath == null || ksPath.trim().isEmpty() || ksPassEnv == null) {
            throw new IllegalStateException(ERR_MISSING_TLS_ENV);
        }

        char[] ksPass = ksPassEnv.toCharArray();
        try (FileInputStream fis = new FileInputStream(ksPath)) {
            KeyStore ks = KeyStore.getInstance(KEYSTORE_TYPE_JKS);
            ks.load(fis, ksPass);
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, ksPass);

            SSLContext sslContext = SSLContext.getInstance(TLS_PROTOCOL_V12);
            sslContext.init(kmf.getKeyManagers(), null, null);
            SSLServerSocketFactory ssf = sslContext.getServerSocketFactory();
            SSLServerSocket sslServer = (SSLServerSocket) ssf.createServerSocket(port);
            sslServer.setEnabledProtocols(new String[]{TLS_PROTOCOL_V12});
            return sslServer;
        } finally {
            Arrays.fill(ksPass, WIPE_CHAR);
        }
    }

    public void stop(ExecutorService pool) {
        running = false;
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException ignored) {
            // Ignorar al apagar.
        }
        pool.shutdownNow();
    }

    public static void main(String[] args) throws Exception {
        int port = parsePort(System.getenv(ENV_PROXY_PORT), DEFAULT_PORT);
        boolean tls = Boolean.parseBoolean(System.getenv(ENV_TLS_ENABLED));

        FrameHandler day2PlaceholderHandler = new FrameHandler() {
            @Override
            public byte[] handle(String clientIp, byte[] requestFrame) {
                System.out.printf(LOG_FRAME_RECEIVED, clientIp, requestFrame.length);
                return DAY2_ACK_JSON.getBytes(StandardCharsets.UTF_8);
            }
        };

        new SecureVaultProxy(port, tls, day2PlaceholderHandler).start();
    }

    private static int parsePort(String raw, int fallback) {
        if (raw == null || raw.trim().isEmpty()) {
            return fallback;
        }
        int parsed = Integer.parseInt(raw.trim());
        if (parsed < MIN_PORT || parsed > MAX_PORT) {
            throw new IllegalArgumentException(ERR_INVALID_PORT + parsed);
        }
        return parsed;
    }
}
