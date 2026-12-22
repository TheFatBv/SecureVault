package securevault.proxy;

import java.io.FileInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import securevault.proxy.config.ProxyConfig;
import securevault.proxy.net.ClientConnectionHandler;
import securevault.proxy.net.FrameHandler;
import securevault.proxy.net.M2mForwarderHandler;
import securevault.proxy.security.IpRateLimiter;

/**
 * Entry point for the SecureVault perimeter Proxy / WAF.
 * Supports environment-configured TLS 1.2 and a bounded anti-DoS thread pool.
 */
public class SecureVaultProxy {

    private static final String ENV_TLS_KEYSTORE_PATH = "SECUREVAULT_TLS_KEYSTORE_PATH";
    private static final String ENV_TLS_KEYSTORE_PASS = "SECUREVAULT_TLS_KEYSTORE_PASS";

    private static final String DEFAULT_BIND_HOST = "127.0.0.1";
    private static final int BACKLOG = 64;
    private static final int CORE_THREADS = 8;
    private static final int MAX_THREADS = 32;
    private static final long KEEP_ALIVE_SECONDS = 60L;
    private static final int QUEUE_CAPACITY = 128;

    private static final String KEYSTORE_TYPE_JKS = "JKS";
    private static final String KEYSTORE_TYPE_PKCS12 = "PKCS12";
    private static final String EXT_P12 = ".p12";
    private static final String EXT_PFX = ".pfx";
    private static final String TLS_PROTOCOL_V12 = "TLSv1.2";
    private static final String[] STRONG_TLS_CIPHERS = {
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    };
    private static final char WIPE_CHAR = '\0';
    private static final String SHUTDOWN_THREAD_NAME = "proxy-shutdown";

    private static final String LOG_LISTENING = "[Proxy] Listening on %s:%d (TLS=%s)%n";
    private static final String LOG_TLS_DISABLED_WARN = "[Proxy] WARNING: TLS disabled (local test mode).";
    private static final String LOG_POOL_SATURATED = "[Proxy] Thread pool saturated, rejecting connection.";
    private static final String LOG_ACCEPT_ERROR = "[Proxy] Error in accept(): ";
    private static final String ERR_MISSING_TLS_ENV = "Missing SECUREVAULT_TLS_KEYSTORE_PATH or SECUREVAULT_TLS_KEYSTORE_PASS.";

    private final String bindHost;
    private final int port;
    private final boolean tlsEnabled;
    private final FrameHandler frameHandler;
    private final IpRateLimiter rateLimiter;
    private final int maxClientFrameBytes;
    private volatile boolean running;
    private ServerSocket serverSocket;
    private ExecutorService workerPool;

    public SecureVaultProxy(
            int port,
            boolean tlsEnabled,
            FrameHandler frameHandler,
            IpRateLimiter rateLimiter,
            int maxClientFrameBytes) {
        this(DEFAULT_BIND_HOST, port, tlsEnabled, frameHandler, rateLimiter, maxClientFrameBytes);
    }

    public SecureVaultProxy(
            String bindHost,
            int port,
            boolean tlsEnabled,
            FrameHandler frameHandler,
            IpRateLimiter rateLimiter,
            int maxClientFrameBytes) {
        this.bindHost = (bindHost == null || bindHost.trim().isEmpty()) ? DEFAULT_BIND_HOST : bindHost.trim();
        this.port = port;
        this.tlsEnabled = tlsEnabled;
        this.frameHandler = frameHandler;
        this.rateLimiter = rateLimiter;
        this.maxClientFrameBytes = maxClientFrameBytes;
    }

    public void start() throws IOException, GeneralSecurityException {
        this.workerPool = new ThreadPoolExecutor(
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
                stop();
            }
        }, SHUTDOWN_THREAD_NAME));

        System.out.printf(LOG_LISTENING, bindHost, port, tlsEnabled);

        while (running) {
            try {
                Socket clientSocket = serverSocket.accept();
                try {
                    workerPool.execute(new ClientConnectionHandler(
                            clientSocket,
                            maxClientFrameBytes,
                            frameHandler,
                            rateLimiter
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
        InetAddress addr = InetAddress.getByName(bindHost);
        if (!tlsEnabled) {
            System.out.println(LOG_TLS_DISABLED_WARN);
            return new ServerSocket(port, BACKLOG, addr);
        }

        String ksPath = System.getenv(ENV_TLS_KEYSTORE_PATH);
        String ksPassEnv = System.getenv(ENV_TLS_KEYSTORE_PASS);
        if (ksPath == null || ksPath.trim().isEmpty() || ksPassEnv == null || ksPassEnv.isEmpty()) {
            throw new IllegalStateException(ERR_MISSING_TLS_ENV);
        }

        char[] ksPass = ksPassEnv.toCharArray();
        try (FileInputStream fis = new FileInputStream(ksPath)) {
            KeyStore ks = KeyStore.getInstance(resolveKeyStoreType(ksPath));
            ks.load(fis, ksPass);
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, ksPass);

            SSLContext sslContext = SSLContext.getInstance(TLS_PROTOCOL_V12);
            sslContext.init(kmf.getKeyManagers(), null, null);
            SSLServerSocketFactory ssf = sslContext.getServerSocketFactory();
            SSLServerSocket sslServer = (SSLServerSocket) ssf.createServerSocket(port, BACKLOG, addr);
            sslServer.setEnabledProtocols(new String[]{TLS_PROTOCOL_V12});
            sslServer.setEnabledCipherSuites(selectStrongCipherSuites(sslServer.getSupportedCipherSuites()));
            return sslServer;
        } finally {
            Arrays.fill(ksPass, WIPE_CHAR);
        }
    }

    private static String[] selectStrongCipherSuites(String[] supportedSuites)
            throws GeneralSecurityException {
        Set<String> supported = new HashSet<>();
        Collections.addAll(supported, supportedSuites);
        List<String> selected = new ArrayList<>();
        for (String suite : STRONG_TLS_CIPHERS) {
            if (supported.contains(suite)) {
                selected.add(suite);
            }
        }
        if (selected.isEmpty()) {
            throw new GeneralSecurityException("No strong ECDHE+AES-GCM TLS 1.2 cipher suites available.");
        }
        return selected.toArray(new String[selected.size()]);
    }

    private static String resolveKeyStoreType(String path) {
        String lower = path.trim().toLowerCase(Locale.ROOT);
        return (lower.endsWith(EXT_P12) || lower.endsWith(EXT_PFX))
                ? KEYSTORE_TYPE_PKCS12
                : KEYSTORE_TYPE_JKS;
    }

    public void stop() {
        running = false;
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException ignored) {
            // Ignore errors during shutdown.
        }
        if (workerPool != null) {
            workerPool.shutdownNow();
        }
        if (frameHandler instanceof AutoCloseable) {
            try {
                ((AutoCloseable) frameHandler).close();
            } catch (Exception ignored) {
                // Ignore errors during shutdown.
            }
        }
    }

    public static void main(String[] args) throws Exception {
        ProxyConfig config = ProxyConfig.fromEnv();
        IpRateLimiter limiter = new IpRateLimiter(
                config.getRateLimitMaxRequests(),
                config.getRateLimitWindowMs()
        );
        M2mForwarderHandler forwarder = new M2mForwarderHandler(
                config.getCoreHost(),
                config.getCorePort(),
                config.getAccessKeyId(),
                config.getPsk(),
                config.getMaxM2mFrameBytes()
        );
        new SecureVaultProxy(
                config.getBindHost(),
                config.getProxyPort(),
                config.isTlsEnabled(),
                forwarder,
                limiter,
                config.getMaxClientFrameBytes()
        ).start();
    }
}
