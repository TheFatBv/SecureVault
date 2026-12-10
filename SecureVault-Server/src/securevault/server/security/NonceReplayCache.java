package securevault.server.security;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Caché en memoria thread-safe para rechazar nonces repetidos dentro de su ventana TTL (anti-replay).
 */
public final class NonceReplayCache {

    private static final long MIN_VALID_TTL_MS = 1L;
    private static final int CLEANUP_THRESHOLD = 4096;

    private final ConcurrentHashMap<String, Long> seenNonces = new ConcurrentHashMap<>();

    public boolean registerIfFresh(String nonce, long ttlMs) {
        if (nonce == null || nonce.trim().isEmpty() || ttlMs < MIN_VALID_TTL_MS) {
            return false;
        }
        long now = System.currentTimeMillis();
        if (seenNonces.size() > CLEANUP_THRESHOLD) {
            evictExpired(now);
        }
        long expiresAt = now + ttlMs;
        Long existing = seenNonces.putIfAbsent(nonce, expiresAt);
        if (existing == null) {
            return true;
        }
        if (existing < now) {
            return seenNonces.replace(nonce, existing, expiresAt);
        }
        return false;
    }

    private void evictExpired(long now) {
        Iterator<Map.Entry<String, Long>> it = seenNonces.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue() < now) {
                it.remove();
            }
        }
    }
}
