package securevault.server.security;

import java.sql.Timestamp;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * In-memory failed login attempt tracker.
 * Per schema design, failure counters live strictly in memory and trigger a temporary
 * {@code locked_until} timestamp in {@code user_credentials} once the threshold is reached.
 */
public final class LoginAttemptTracker {

    public static final int DEFAULT_MAX_FAILED_ATTEMPTS = 5;
    public static final long DEFAULT_LOCK_DURATION_MS = 300_000L;

    private final int maxFailedAttempts;
    private final long lockDurationMs;
    private final ConcurrentHashMap<Integer, AtomicInteger> attemptsByUserId = new ConcurrentHashMap<>();

    public LoginAttemptTracker() {
        this(DEFAULT_MAX_FAILED_ATTEMPTS, DEFAULT_LOCK_DURATION_MS);
    }

    public LoginAttemptTracker(int maxFailedAttempts, long lockDurationMs) {
        if (maxFailedAttempts < 1 || lockDurationMs < 1_000L) {
            throw new IllegalArgumentException("Invalid lockout configuration.");
        }
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockDurationMs = lockDurationMs;
    }

    /**
     * Increments failed attempt count for {@code userId}.
     * Returns a non-null {@link Timestamp} when the lockout threshold is reached.
     */
    public Timestamp recordFailure(int userId) {
        AtomicInteger counter = attemptsByUserId.computeIfAbsent(userId, k -> new AtomicInteger(0));
        int current = counter.incrementAndGet();
        if (current >= maxFailedAttempts) {
            attemptsByUserId.remove(userId);
            return new Timestamp(System.currentTimeMillis() + lockDurationMs);
        }
        return null;
    }

    public void reset(int userId) {
        attemptsByUserId.remove(userId);
    }
}
