package securevault.server.security;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import securevault.common.security.ReadOnceChars;

/**
 * In-memory one-time MFA challenge store.
 * Generates 6-digit OTPs in {@code char[]}, stores salted SHA-256 digests in memory,
 * and enforces TTL, maximum attempts, and single-use consumption.
 */
public final class MfaChallengeStore {

    public static final int OTP_DIGITS = 6;
    public static final long DEFAULT_TTL_MS = 120_000L;
    public static final int DEFAULT_MAX_ATTEMPTS = 3;

    private static final int SALT_BYTES = 16;
    private static final int CLEANUP_THRESHOLD = 1024;
    private static final char WIPE_CHAR = '\0';
    private static final byte WIPE_BYTE = 0;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final long ttlMs;
    private final int maxAttempts;
    private final ConcurrentHashMap<String, ChallengeEntry> challenges = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Integer, Object> userLocks = new ConcurrentHashMap<>();

    public MfaChallengeStore() {
        this(DEFAULT_TTL_MS, DEFAULT_MAX_ATTEMPTS);
    }

    public MfaChallengeStore(long ttlMs, int maxAttempts) {
        if (ttlMs < 10_000L || maxAttempts < 1) {
            throw new IllegalArgumentException("Invalid MFA challenge store configuration.");
        }
        this.ttlMs = ttlMs;
        this.maxAttempts = maxAttempts;
    }

    public IssuedChallenge issueChallenge(int userId, String username, String role, String email) {
        long now = System.currentTimeMillis();
        if (challenges.size() > CLEANUP_THRESHOLD) {
            evictExpired(now);
        }

        // Atomically invalidate previous unconsumed challenges for this user and register the new one.
        String challengeId;
        ReadOnceChars otpContainer;
        synchronized (userLock(userId)) {
            invalidateUserChallenges(userId);

            char[] otpChars = generateNumericOtp(OTP_DIGITS);
            byte[] salt = new byte[SALT_BYTES];
            SECURE_RANDOM.nextBytes(salt);
            byte[] otpHash = hashOtp(salt, otpChars);

            challengeId = UUID.randomUUID().toString();
            long expiresAtMs = now + ttlMs;
            challenges.put(challengeId, new ChallengeEntry(
                    userId, username, role, salt, otpHash, expiresAtMs, maxAttempts));

            otpContainer = new ReadOnceChars(otpChars);
            Arrays.fill(otpChars, WIPE_CHAR);
        }
        return new IssuedChallenge(challengeId, email, otpContainer, ttlMs / 1000L);
    }

    public VerificationResult verifyAndConsume(String challengeId, ReadOnceChars otpContainer) {
        if (challengeId == null || challengeId.trim().isEmpty() || otpContainer == null) {
            if (otpContainer != null) {
                otpContainer.close();
            }
            return VerificationResult.rejected();
        }

        String key = challengeId.trim();
        char[] candidate = otpContainer.consume();
        try {
            ChallengeEntry entry = challenges.get(key);
            if (entry == null) {
                return VerificationResult.rejected();
            }
            synchronized (entry) {
                if (entry.consumed || System.currentTimeMillis() > entry.expiresAtMs) {
                    challenges.remove(key, entry);
                    return VerificationResult.rejected(entry.userId);
                }

                byte[] candidateHash = hashOtp(entry.salt, candidate);
                boolean matches = MessageDigest.isEqual(entry.otpHash, candidateHash);
                Arrays.fill(candidateHash, WIPE_BYTE);

                if (matches) {
                    entry.consumed = true;
                    challenges.remove(key, entry);
                    return VerificationResult.accepted(entry.userId, entry.username, entry.role);
                }

                entry.remainingAttempts--;
                if (entry.remainingAttempts <= 0) {
                    entry.consumed = true;
                    challenges.remove(key, entry);
                }
                return VerificationResult.rejected(entry.userId);
            }
        } finally {
            Arrays.fill(candidate, WIPE_CHAR);
        }
    }

    public long getTtlSeconds() {
        return ttlMs / 1000L;
    }

    /**
     * Verifies and consumes an active one-time Step-Up MFA OTP issued for {@code userId},
     * optionally enforcing exact correlation with {@code challengeId}.
     */
    public boolean verifyAndConsumeForUser(int userId, String challengeId, ReadOnceChars otpContainer) {
        if (userId < 1 || otpContainer == null) {
            if (otpContainer != null) {
                otpContainer.close();
            }
            return false;
        }
        if (challengeId == null || challengeId.trim().isEmpty()) {
            return verifyAndConsumeForUser(userId, otpContainer);
        }
        String key = challengeId.trim();
        char[] candidate = otpContainer.consume();
        try {
            ChallengeEntry entry = challenges.get(key);
            if (entry == null || entry.userId != userId) {
                return false;
            }
            synchronized (entry) {
                if (entry.consumed || System.currentTimeMillis() > entry.expiresAtMs) {
                    challenges.remove(key, entry);
                    return false;
                }
                byte[] candidateHash = hashOtp(entry.salt, candidate);
                boolean matches = MessageDigest.isEqual(entry.otpHash, candidateHash);
                Arrays.fill(candidateHash, WIPE_BYTE);

                if (matches) {
                    entry.consumed = true;
                    challenges.remove(key, entry);
                    return true;
                }
                entry.remainingAttempts--;
                if (entry.remainingAttempts <= 0) {
                    entry.consumed = true;
                    challenges.remove(key, entry);
                }
                return false;
            }
        } finally {
            Arrays.fill(candidate, WIPE_CHAR);
        }
    }

    /**
     * Verifies and consumes an active one-time Step-Up MFA OTP issued for {@code userId}.
     * Used during critical {@code ORDER_DECIDE} operations by an Authorizer.
     */
    public boolean verifyAndConsumeForUser(int userId, ReadOnceChars otpContainer) {
        if (userId < 1 || otpContainer == null) {
            if (otpContainer != null) {
                otpContainer.close();
            }
            return false;
        }
        char[] candidate = otpContainer.consume();
        try {
            long now = System.currentTimeMillis();
            for (Map.Entry<String, ChallengeEntry> mapEntry : challenges.entrySet()) {
                ChallengeEntry entry = mapEntry.getValue();
                if (entry.userId != userId) {
                    continue;
                }
                synchronized (entry) {
                    if (entry.consumed || now > entry.expiresAtMs) {
                        challenges.remove(mapEntry.getKey(), entry);
                        continue;
                    }
                    byte[] candidateHash = hashOtp(entry.salt, candidate);
                    boolean matches = MessageDigest.isEqual(entry.otpHash, candidateHash);
                    Arrays.fill(candidateHash, WIPE_BYTE);

                    if (matches) {
                        entry.consumed = true;
                        challenges.remove(mapEntry.getKey(), entry);
                        return true;
                    }
                    entry.remainingAttempts--;
                    if (entry.remainingAttempts <= 0) {
                        entry.consumed = true;
                        challenges.remove(mapEntry.getKey(), entry);
                    }
                    return false;
                }
            }
            return false;
        } finally {
            Arrays.fill(candidate, WIPE_CHAR);
        }
    }

    private static char[] generateNumericOtp(int digits) {
        char[] otp = new char[digits];
        for (int i = 0; i < digits; i++) {
            otp[i] = (char) ('0' + SECURE_RANDOM.nextInt(10));
        }
        return otp;
    }

    private static byte[] hashOtp(byte[] salt, char[] otpChars) {
        CharBuffer cb = CharBuffer.wrap(otpChars);
        ByteBuffer bb = StandardCharsets.UTF_8.encode(cb);
        byte[] otpBytes = new byte[bb.remaining()];
        bb.get(otpBytes);
        if (bb.hasArray()) {
            Arrays.fill(bb.array(), WIPE_BYTE);
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(salt);
            md.update(otpBytes);
            return md.digest();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable.", ex);
        } finally {
            Arrays.fill(otpBytes, WIPE_BYTE);
        }
    }

    private Object userLock(int userId) {
        return userLocks.computeIfAbsent(userId, k -> new Object());
    }

    private void invalidateUserChallenges(int userId) {
        for (Map.Entry<String, ChallengeEntry> mapEntry : challenges.entrySet()) {
            ChallengeEntry entry = mapEntry.getValue();
            if (entry.userId != userId) {
                continue;
            }
            synchronized (entry) {
                if (entry.userId == userId) {
                    entry.consumed = true;
                    challenges.remove(mapEntry.getKey(), entry);
                }
            }
        }
    }

    private void evictExpired(long now) {
        for (Map.Entry<String, ChallengeEntry> mapEntry : challenges.entrySet()) {
            ChallengeEntry entry = mapEntry.getValue();
            if (entry.consumed || now > entry.expiresAtMs) {
                challenges.remove(mapEntry.getKey(), entry);
            }
        }
    }

    private static final class ChallengeEntry {
        final int userId;
        final String username;
        final String role;
        final byte[] salt;
        final byte[] otpHash;
        final long expiresAtMs;
        int remainingAttempts;
        volatile boolean consumed;

        ChallengeEntry(
                int userId,
                String username,
                String role,
                byte[] salt,
                byte[] otpHash,
                long expiresAtMs,
                int remainingAttempts) {
            this.userId = userId;
            this.username = username;
            this.role = role;
            this.salt = salt;
            this.otpHash = otpHash;
            this.expiresAtMs = expiresAtMs;
            this.remainingAttempts = remainingAttempts;
            this.consumed = false;
        }
    }

    public static final class IssuedChallenge {
        private final String challengeId;
        private final String destinationEmail;
        private final ReadOnceChars otpChars;
        private final long expiresInSec;

        public IssuedChallenge(
                String challengeId,
                String destinationEmail,
                ReadOnceChars otpChars,
                long expiresInSec) {
            this.challengeId = challengeId;
            this.destinationEmail = destinationEmail;
            this.otpChars = otpChars;
            this.expiresInSec = expiresInSec;
        }

        public String getChallengeId() { return challengeId; }
        public String getDestinationEmail() { return destinationEmail; }
        public ReadOnceChars getOtpChars() { return otpChars; }
        public long getExpiresInSec() { return expiresInSec; }
    }

    public static final class VerificationResult {
        private final boolean valid;
        private final int userId;
        private final String username;
        private final String role;

        private VerificationResult(boolean valid, int userId, String username, String role) {
            this.valid = valid;
            this.userId = userId;
            this.username = username;
            this.role = role;
        }

        static VerificationResult accepted(int userId, String username, String role) {
            return new VerificationResult(true, userId, username, role);
        }

        static VerificationResult rejected() {
            return new VerificationResult(false, 0, null, null);
        }

        static VerificationResult rejected(int userId) {
            return new VerificationResult(false, userId, null, null);
        }

        public boolean isValid() { return valid; }
        public int getUserId() { return userId; }
        public String getUsername() { return username; }
        public String getRole() { return role; }
    }
}
