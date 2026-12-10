package securevault.proxy.security;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Limitador de tasa por dirección IP (ventana fija thread-safe) para mitigar DoS y fuerza bruta.
 */
public final class IpRateLimiter {

    private static final int MIN_VALID_MAX_REQUESTS = 1;
    private static final long MIN_VALID_WINDOW_MS = 1L;
    private static final int INITIAL_COUNT = 0;
    private static final int COUNT_STEP = 1;
    private static final int CLEANUP_THRESHOLD = 1024;
    private static final long EXPIRY_WINDOW_MULTIPLIER = 2L;

    private static final String UNKNOWN_CLIENT_IP = "unknown";
    private static final String ERR_INVALID_PARAMS = "Parámetros de RateLimiter inválidos.";

    private final int maxRequests;
    private final long windowMs;
    private final ConcurrentHashMap<String, WindowCounter> counters = new ConcurrentHashMap<>();

    public IpRateLimiter(int maxRequests, long windowMs) {
        if (maxRequests < MIN_VALID_MAX_REQUESTS || windowMs < MIN_VALID_WINDOW_MS) {
            throw new IllegalArgumentException(ERR_INVALID_PARAMS);
        }
        this.maxRequests = maxRequests;
        this.windowMs = windowMs;
    }

    public boolean tryAcquire(String clientIp) {
        String key = (clientIp == null || clientIp.trim().isEmpty()) ? UNKNOWN_CLIENT_IP : clientIp;
        long now = System.currentTimeMillis();

        if (counters.size() > CLEANUP_THRESHOLD) {
            evictExpired(now);
        }

        WindowCounter counter = counters.computeIfAbsent(key, k -> new WindowCounter(now));
        return counter.incrementAndCheck(now, windowMs, maxRequests);
    }

    private void evictExpired(long now) {
        Iterator<Map.Entry<String, WindowCounter>> it = counters.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue().isExpired(now, windowMs)) {
                it.remove();
            }
        }
    }

    private static final class WindowCounter {

        private long windowStartMs;
        private int count;

        WindowCounter(long now) {
            this.windowStartMs = now;
            this.count = INITIAL_COUNT;
        }

        synchronized boolean incrementAndCheck(long now, long windowMs, int maxRequests) {
            if (now - windowStartMs >= windowMs) {
                windowStartMs = now;
                count = INITIAL_COUNT;
            }
            count += COUNT_STEP;
            return count <= maxRequests;
        }

        synchronized boolean isExpired(long now, long windowMs) {
            return (now - windowStartMs) >= (windowMs * EXPIRY_WINDOW_MULTIPLIER);
        }
    }
}
