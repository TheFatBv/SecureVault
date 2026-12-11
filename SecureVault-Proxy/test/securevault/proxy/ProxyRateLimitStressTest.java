package securevault.proxy;

import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import securevault.common.net.FrameCodec;
import securevault.common.net.M2mProtocol;
import securevault.common.util.MiniJson;
import securevault.proxy.net.FrameHandler;
import securevault.proxy.security.IpRateLimiter;

/**
 * Day 7 Rate Limiting stress test against a live {@link SecureVaultProxy}.
 * Verifies that requests within the IP budget reach the backend, while burst
 * traffic beyond the limit is immediately rejected with {@code 429_RATE_LIMIT}
 * at the perimeter without touching the Core.
 */
public final class ProxyRateLimitStressTest {

    private static final String LOOPBACK = "127.0.0.1";
    private static final int RATE_LIMIT_MAX = 5;
    private static final long RATE_LIMIT_WINDOW_MS = 10_000L;
    private static final int TOTAL_BURST_REQUESTS = 12;
    private static final int SOCKET_TIMEOUT_MS = 5_000;
    private static final int STARTUP_WAIT_MS = 250;

    private ProxyRateLimitStressTest() {
    }

    public static void main(String[] args) throws Exception {
        int proxyPort;
        try (ServerSocket probe = new ServerSocket(0)) {
            proxyPort = probe.getLocalPort();
        }

        final AtomicInteger backendHits = new AtomicInteger(0);
        FrameHandler stubBackend = (clientIp, requestFrame) -> {
            backendHits.incrementAndGet();
            return ("{\"status\":\"OK\",\"code\":\"200_OK\",\"message\":\"forwarded\"}")
                    .getBytes(StandardCharsets.UTF_8);
        };

        IpRateLimiter limiter = new IpRateLimiter(RATE_LIMIT_MAX, RATE_LIMIT_WINDOW_MS);
        final SecureVaultProxy proxy = new SecureVaultProxy(
                proxyPort, false, stubBackend, limiter, FrameCodec.DEFAULT_MAX_CLIENT_FRAME_BYTES
        );

        Thread serverThread = new Thread(() -> {
            try {
                proxy.start();
            } catch (Exception ignored) {
                // Expected on shutdown.
            }
        }, "proxy-stress-test");
        serverThread.setDaemon(true);
        serverThread.start();
        Thread.sleep(STARTUP_WAIT_MS);

        int okCount = 0;
        int rateLimitedCount = 0;

        try {
            byte[] payload = "{\"ping\":1}".getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < TOTAL_BURST_REQUESTS; i++) {
                try (Socket sock = new Socket(LOOPBACK, proxyPort)) {
                    sock.setSoTimeout(SOCKET_TIMEOUT_MS);
                    FrameCodec.writeFrame(sock.getOutputStream(), payload, FrameCodec.DEFAULT_MAX_CLIENT_FRAME_BYTES);
                    byte[] respBytes = FrameCodec.readFrame(sock.getInputStream(), FrameCodec.DEFAULT_MAX_CLIENT_FRAME_BYTES);
                    Map<String, Object> resp = MiniJson.parseObject(new String(respBytes, StandardCharsets.UTF_8));
                    String code = String.valueOf(resp.get(M2mProtocol.FIELD_CODE));
                    if (M2mProtocol.CODE_OK.equals(code)) {
                        okCount++;
                    } else if (M2mProtocol.CODE_RATE_LIMIT.equals(code)) {
                        rateLimitedCount++;
                    } else {
                        throw new AssertionError("Unexpected proxy response code: " + code);
                    }
                }
            }
        } finally {
            proxy.stop();
        }

        if (okCount != RATE_LIMIT_MAX) {
            throw new AssertionError("Expected exactly " + RATE_LIMIT_MAX + " allowed requests, got " + okCount);
        }
        if (rateLimitedCount != (TOTAL_BURST_REQUESTS - RATE_LIMIT_MAX)) {
            throw new AssertionError("Expected " + (TOTAL_BURST_REQUESTS - RATE_LIMIT_MAX)
                    + " rate-limited responses, got " + rateLimitedCount);
        }
        if (backendHits.get() != RATE_LIMIT_MAX) {
            throw new AssertionError("Rate-limited requests must NEVER reach Core! Backend hits=" + backendHits.get());
        }

        System.out.println("[TEST OK] ProxyRateLimitStressTest: " + okCount + " permitidas, "
                + rateLimitedCount + " bloqueadas con 429_RATE_LIMIT (0 impactos extra al Core).");
    }
}
