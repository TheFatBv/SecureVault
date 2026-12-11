package securevault.server.security;

/**
 * Immutable claims extracted from a validated {@code Header.Payload.Signature} token.
 */
public final class TokenClaims {

    private final String tokenId;
    private final int userId;
    private final String username;
    private final String role;
    private final long issuedAtEpochSec;
    private final long expiresAtEpochSec;

    public TokenClaims(
            String tokenId,
            int userId,
            String username,
            String role,
            long issuedAtEpochSec,
            long expiresAtEpochSec) {
        this.tokenId = tokenId;
        this.userId = userId;
        this.username = username;
        this.role = role;
        this.issuedAtEpochSec = issuedAtEpochSec;
        this.expiresAtEpochSec = expiresAtEpochSec;
    }

    public String getTokenId() {
        return tokenId;
    }

    public int getUserId() {
        return userId;
    }

    public String getUsername() {
        return username;
    }

    public String getRole() {
        return role;
    }

    public long getIssuedAtEpochSec() {
        return issuedAtEpochSec;
    }

    public long getExpiresAtEpochSec() {
        return expiresAtEpochSec;
    }
}
