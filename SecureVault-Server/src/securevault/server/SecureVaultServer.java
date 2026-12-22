package securevault.server;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import securevault.common.net.FrameCodec;
import securevault.common.security.ReadOnceBytes;
import securevault.server.config.ServerConfig;
import securevault.server.db.AuditRepository;
import securevault.server.db.DatabaseConnectionFactory;
import securevault.server.db.OrderRepository;
import securevault.server.db.RevokedTokenRepository;
import securevault.server.db.RoleRepository;
import securevault.server.db.UserRepository;
import securevault.server.net.CoreRequestHandler;
import securevault.server.net.CoreRouterHandler;
import securevault.server.net.ProxyConnectionHandler;
import securevault.server.security.CoreAuthService;
import securevault.server.security.M2mAuthenticator;
import securevault.server.security.NonceReplayCache;
import securevault.server.security.TokenManager;
import securevault.server.service.AuditActionDispatcher;
import securevault.server.service.AuditService;
import securevault.server.service.OrderActionDispatcher;
import securevault.server.service.OrderService;
import securevault.server.service.UserPublicKeyLookup;

/**
 * Entry point for SecureVault-Server (Core).
 */
public class SecureVaultServer {

    private static final int BACKLOG = 64;
    private static final int CORE_THREADS = 8;
    private static final int MAX_THREADS = 32;
    private static final long KEEP_ALIVE_SECONDS = 60L;
    private static final int QUEUE_CAPACITY = 128;

    private static final String SHUTDOWN_THREAD_NAME = "core-shutdown";
    private static final String LOG_JDBC_READY = "[Core] JDBC connected. Loaded roles=%d%n";
    private static final String LOG_LISTENING = "[Core] Listening internally on %s:%d%n";
    private static final String LOG_POOL_SATURATED = "[Core] Thread pool saturated, closing connection.";
    private static final String LOG_ACCEPT_ERROR = "[Core] Error in accept(): ";

    private final String bindHost;
    private final int port;
    private final M2mAuthenticator m2mAuth;
    private final CoreRequestHandler requestHandler;
    private volatile boolean running;
    private ServerSocket serverSocket;
    private ExecutorService workerPool;

    public SecureVaultServer(
            String bindHost,
            int port,
            M2mAuthenticator m2mAuth,
            CoreRequestHandler requestHandler) {
        this.bindHost = bindHost;
        this.port = port;
        this.m2mAuth = m2mAuth;
        this.requestHandler = requestHandler;
    }

    public void start() throws IOException {
        this.workerPool = new ThreadPoolExecutor(
                CORE_THREADS,
                MAX_THREADS,
                KEEP_ALIVE_SECONDS,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<Runnable>(QUEUE_CAPACITY),
                new ThreadPoolExecutor.AbortPolicy()
        );

        this.serverSocket = new ServerSocket(port, BACKLOG, InetAddress.getByName(bindHost));
        this.running = true;

        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override
            public void run() {
                stop();
            }
        }, SHUTDOWN_THREAD_NAME));

        System.out.printf(LOG_LISTENING, bindHost, port);

        while (running) {
            try {
                Socket proxySocket = serverSocket.accept();
                try {
                    workerPool.execute(new ProxyConnectionHandler(
                            proxySocket,
                            m2mAuth,
                            requestHandler,
                            FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES
                    ));
                } catch (RejectedExecutionException rex) {
                    System.err.println(LOG_POOL_SATURATED);
                    proxySocket.close();
                }
            } catch (IOException ex) {
                if (running) {
                    System.err.println(LOG_ACCEPT_ERROR + ex.getMessage());
                }
            }
        }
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
        m2mAuth.close();
    }

    public static void main(String[] args) throws Exception {
        ServerConfig config = ServerConfig.fromEnv();
        try (DatabaseConnectionFactory dbFactory = new DatabaseConnectionFactory(
                config.getDbUrl(), config.getDbUser(), config.getDbPassword());
             TokenManager tokenManager = new TokenManager(config.getTokenSigningKey())) {

            RoleRepository roleRepo = new RoleRepository(dbFactory);
            UserRepository userRepo = new UserRepository(dbFactory);
            RevokedTokenRepository revokedRepo = new RevokedTokenRepository(dbFactory);
            System.out.printf(LOG_JDBC_READY, roleRepo.findAll().size());

            M2mAuthenticator m2mAuth = new M2mAuthenticator(
                    config.getAccessKeyId(),
                    config.getPsk(),
                    new NonceReplayCache()
            );

            CoreAuthService authService = new CoreAuthService.Builder()
                    .userStore(userRepo)
                    .revokedTokenStore(revokedRepo)
                    .tokenManager(tokenManager)
                    .tokenTtlSeconds(config.getTokenTtlSeconds())
                    .build();

            AuditRepository auditRepo = new AuditRepository(dbFactory);
            AuditService auditService = new AuditService(auditRepo);
            AuditActionDispatcher auditDispatcher = new AuditActionDispatcher(auditService);

            OrderService orderService = null;
            OrderActionDispatcher orderDispatcher = null;
            ReadOnceBytes dataMasterKey = ServerConfig.loadOptionalDataMasterKeyFromEnv();
            if (dataMasterKey != null) {
                OrderRepository orderRepo = new OrderRepository(dbFactory);
                orderService = new OrderService(
                        orderRepo,
                        UserPublicKeyLookup.fromUserRepository(userRepo),
                        authService.asStepUpVerifier(),
                        new NonceReplayCache(),
                        dataMasterKey,
                        auditService
                );
                orderDispatcher = new OrderActionDispatcher(orderService);
                System.out.println("[Core] OrderService enabled (AES-256-GCM at-rest encryption + SHA256withRSA).");
            } else {
                System.err.println("[Core] SECUREVAULT_DATA_KEY_B64 not set; order endpoints disabled until configured.");
            }

            try {
                CoreRequestHandler routerHandler = new CoreRouterHandler(
                        config.getCorePrivateKey(),
                        new NonceReplayCache(),
                        authService,
                        orderDispatcher,
                        auditDispatcher,
                        auditService
                );

                new SecureVaultServer(config.getBindHost(), config.getPort(), m2mAuth, routerHandler).start();
            } finally {
                if (orderService != null) {
                    orderService.close();
                }
            }
        }
    }
}
