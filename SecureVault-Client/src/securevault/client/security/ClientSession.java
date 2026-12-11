package securevault.client.security;

import java.util.Arrays;

/**
 * Active authenticated client session. Stores the bearer token in a wipeable {@code char[]}
 * and zeroes it upon logout or application shutdown.
 */
public final class ClientSession {

    private static final char WIPE_CHAR = '\0';

    private final String username;
    private final String role;
    private final long expiresAtEpochSec;
    private char[] tokenChars;
    private boolean active;

    public ClientSession(char[] tokenChars, String username, String role, long expiresAtEpochSec) {
        if (tokenChars == null || tokenChars.length == 0) {
            throw new IllegalArgumentException("Session token cannot be empty.");
        }
        this.tokenChars = Arrays.copyOf(tokenChars, tokenChars.length);
        this.username = username;
        this.role = role;
        this.expiresAtEpochSec = expiresAtEpochSec;
        this.active = true;
    }

    public synchronized char[] copyTokenChars() {
        if (!active || tokenChars == null) {
            throw new IllegalStateException("Session is closed.");
        }
        return Arrays.copyOf(tokenChars, tokenChars.length);
    }

    public synchronized boolean isActive() {
        return active;
    }

    public String getUsername() {
        return username;
    }

    public String getRole() {
        return role;
    }

    public long getExpiresAtEpochSec() {
        return expiresAtEpochSec;
    }

    public synchronized void clear() {
        if (tokenChars != null) {
            Arrays.fill(tokenChars, WIPE_CHAR);
            tokenChars = null;
        }
        active = false;
    }
}
