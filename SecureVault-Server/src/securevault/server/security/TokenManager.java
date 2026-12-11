package securevault.server.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.HmacUtil;
import securevault.common.security.ReadOnceBytes;
import securevault.common.util.MiniJson;

/**
 * Session token manager using {@code Header.Payload.Signature} format (JWT HS256)
 * signed with {@code HmacSHA256} and verified in constant time.
 */
public final class TokenManager implements AutoCloseable {

    private static final String HEADER_ALG_VALUE = "HS256";
    private static final String HEADER_TYP_VALUE = "JWT";

    private static final String CLAIM_ALG = "alg";
    private static final String CLAIM_TYP = "typ";
    private static final String CLAIM_JTI = "jti";
    private static final String CLAIM_SUB = "sub";
    private static final String CLAIM_USERNAME = "username";
    private static final String CLAIM_ROLE = "role";
    private static final String CLAIM_IAT = "iat";
    private static final String CLAIM_EXP = "exp";

    private static final String TOKEN_SEPARATOR = ".";
    private static final String TOKEN_SPLIT_REGEX = "\\.";
    private static final int EXPECTED_TOKEN_PARTS = 3;
    private static final int INDEX_HEADER = 0;
    private static final int INDEX_PAYLOAD = 1;
    private static final int INDEX_SIGNATURE = 2;
    private static final int SPLIT_KEEP_TRAILING_EMPTY = -1;

    private static final int MIN_SIGNING_KEY_BYTES = 32;
    private static final int MIN_VALID_ID = 1;
    private static final long MIN_VALID_TTL_SEC = 1L;
    private static final long MAX_CLOCK_SKEW_SEC = 5L;
    private static final byte WIPE_BYTE = 0;

    private static final String HEADER_JSON = buildHeaderJson();

    private static final String PART_NAME_HEADER = "Header";
    private static final String PART_NAME_PAYLOAD = "Payload";

    private static final String ERR_KEY_TOO_SHORT = "Token signing key must be at least 32 bytes.";
    private static final String ERR_INVALID_ISSUE_ARGS = "Invalid parameters for token generation.";
    private static final String ERR_EMPTY_TOKEN = "Token is null or empty.";
    private static final String ERR_INVALID_FORMAT = "Invalid token format.";
    private static final String ERR_MALFORMED_SIGNATURE = "Malformed token signature encoding.";
    private static final String ERR_INVALID_SIGNATURE = "Invalid token signature.";
    private static final String ERR_UNSUPPORTED_HEADER = "Unsupported token header algorithm or type.";
    private static final String ERR_MISSING_CLAIMS = "Required token claims are missing or invalid.";
    private static final String ERR_EXPIRED_TOKEN = "Token has expired.";
    private static final String ERR_INVALID_IAT = "Token issued-at timestamp is invalid.";
    private static final String ERR_HMAC_CALC = "Failed to compute token HMAC signature.";
    private static final String ERR_MANAGER_CLOSED = "TokenManager is closed and its signing key has been wiped.";
    private static final String ERR_MALFORMED_JSON = "Malformed token JSON.";
    private static final String ERR_MALFORMED_PART_SUFFIX = " token segment is malformed.";

    private final byte[] signingKey;
    private volatile boolean closed;

    public TokenManager(ReadOnceBytes signingKeyContainer) {
        this(consumeKey(signingKeyContainer));
    }

    public TokenManager(byte[] signingKey) {
        if (signingKey == null || signingKey.length < MIN_SIGNING_KEY_BYTES) {
            throw new IllegalArgumentException(ERR_KEY_TOO_SHORT);
        }
        this.signingKey = Arrays.copyOf(signingKey, signingKey.length);
        this.closed = false;
    }

    private static byte[] consumeKey(ReadOnceBytes container) {
        if (container == null) {
            throw new IllegalArgumentException(ERR_KEY_TOO_SHORT);
        }
        return container.consume();
    }

    private static String buildHeaderJson() {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put(CLAIM_ALG, HEADER_ALG_VALUE);
        header.put(CLAIM_TYP, HEADER_TYP_VALUE);
        return MiniJson.toJson(header);
    }

    /**
     * Generates a signed {@code Header.Payload.Signature} token with a bounded TTL in seconds.
     */
    public String generateToken(int userId, String username, String role, long ttlSeconds) throws TokenException {
        ensureOpen();
        if (userId < MIN_VALID_ID || isBlank(username) || isBlank(role) || ttlSeconds < MIN_VALID_TTL_SEC) {
            throw new IllegalArgumentException(ERR_INVALID_ISSUE_ARGS);
        }

        // 1. Header (Algorithm and Type)
        String headerB64 = base64UrlEncode(HEADER_JSON.getBytes(StandardCharsets.UTF_8));

        // 2. Payload (jti, sub, username, role, iat, exp)
        Instant now = Instant.now();
        long nowSec = now.getEpochSecond();
        long expSec = now.plusSeconds(ttlSeconds).getEpochSecond();
        String jti = UUID.randomUUID().toString();

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put(CLAIM_JTI, jti);
        payload.put(CLAIM_SUB, userId);
        payload.put(CLAIM_USERNAME, username);
        payload.put(CLAIM_ROLE, role);
        payload.put(CLAIM_IAT, nowSec);
        payload.put(CLAIM_EXP, expSec);
        String payloadB64 = base64UrlEncode(MiniJson.toJson(payload).getBytes(StandardCharsets.UTF_8));

        // 3. Cryptographic Signature (HmacSHA256)
        String signingInput = headerB64 + TOKEN_SEPARATOR + payloadB64;
        String signatureB64 = computeHmacSignature(signingInput);

        // 4. Return assembled token (Header.Payload.Signature)
        return signingInput + TOKEN_SEPARATOR + signatureB64;
    }

    /**
     * Validates a token signature, header, and expiration, returning {@code true} if valid.
     */
    public boolean validateToken(String token) {
        try {
            verifyAndParse(token);
            return true;
        } catch (TokenException ex) {
            return false;
        }
    }

    /**
     * Verifies signature, header algorithm/type, and timestamps, returning immutable {@link TokenClaims}.
     */
    public TokenClaims verifyAndParse(String token) throws TokenException {
        ensureOpen();
        if (isBlank(token)) {
            throw new TokenException(ERR_EMPTY_TOKEN);
        }

        String[] parts = token.split(TOKEN_SPLIT_REGEX, SPLIT_KEEP_TRAILING_EMPTY);
        if (parts.length != EXPECTED_TOKEN_PARTS
                || parts[INDEX_HEADER].isEmpty()
                || parts[INDEX_PAYLOAD].isEmpty()
                || parts[INDEX_SIGNATURE].isEmpty()) {
            throw new TokenException(ERR_INVALID_FORMAT);
        }

        String signingInput = parts[INDEX_HEADER] + TOKEN_SEPARATOR + parts[INDEX_PAYLOAD];
        byte[] expectedSig = computeRawHmac(signingInput);
        byte[] actualSig;
        try {
            actualSig = Base64.getUrlDecoder().decode(parts[INDEX_SIGNATURE]);
        } catch (IllegalArgumentException ex) {
            throw new TokenException(ERR_MALFORMED_SIGNATURE, ex);
        }

        if (!MessageDigest.isEqual(expectedSig, actualSig)) {
            throw new TokenException(ERR_INVALID_SIGNATURE);
        }

        Map<String, Object> headerMap = parseJsonSegment(decodeUtf8(parts[INDEX_HEADER], PART_NAME_HEADER));
        Object alg = headerMap.get(CLAIM_ALG);
        Object typ = headerMap.get(CLAIM_TYP);
        if (!HEADER_ALG_VALUE.equals(alg) || !HEADER_TYP_VALUE.equals(typ)) {
            throw new TokenException(ERR_UNSUPPORTED_HEADER);
        }

        Map<String, Object> claims = parseJsonSegment(decodeUtf8(parts[INDEX_PAYLOAD], PART_NAME_PAYLOAD));
        String jti = requireStringClaim(claims, CLAIM_JTI);
        String username = requireStringClaim(claims, CLAIM_USERNAME);
        String role = requireStringClaim(claims, CLAIM_ROLE);
        int userId = requireIntClaim(claims, CLAIM_SUB);
        long iat = requireLongClaim(claims, CLAIM_IAT);
        long exp = requireLongClaim(claims, CLAIM_EXP);

        if (userId < MIN_VALID_ID) {
            throw new TokenException(ERR_MISSING_CLAIMS);
        }

        long nowSec = Instant.now().getEpochSecond();
        if (nowSec >= exp) {
            throw new TokenException(ERR_EXPIRED_TOKEN);
        }
        if (iat > nowSec + MAX_CLOCK_SKEW_SEC) {
            throw new TokenException(ERR_INVALID_IAT);
        }

        return new TokenClaims(jti, userId, username, role, iat, exp);
    }

    private String computeHmacSignature(String signingInput) throws TokenException {
        try {
            return HmacUtil.generateHmacBase64Url(signingKey, signingInput);
        } catch (CryptoException ex) {
            throw new TokenException(ERR_HMAC_CALC, ex);
        }
    }

    private byte[] computeRawHmac(String signingInput) throws TokenException {
        try {
            return HmacUtil.sign(signingKey, signingInput.getBytes(StandardCharsets.UTF_8));
        } catch (CryptoException ex) {
            throw new TokenException(ERR_HMAC_CALC, ex);
        }
    }

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException(ERR_MANAGER_CLOSED);
        }
    }

    @Override
    public void close() {
        if (!closed) {
            Arrays.fill(signingKey, WIPE_BYTE);
            closed = true;
        }
    }

    private static String base64UrlEncode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String decodeUtf8(String base64Url, String partName) throws TokenException {
        try {
            return new String(Base64.getUrlDecoder().decode(base64Url), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            throw new TokenException(partName + ERR_MALFORMED_PART_SUFFIX, ex);
        }
    }

    private static Map<String, Object> parseJsonSegment(String json) throws TokenException {
        try {
            return MiniJson.parseObject(json);
        } catch (IllegalArgumentException ex) {
            throw new TokenException(ERR_MALFORMED_JSON, ex);
        }
    }

    private static String requireStringClaim(Map<String, Object> claims, String key) throws TokenException {
        try {
            return MiniJson.requireString(claims, key);
        } catch (IllegalArgumentException ex) {
            throw new TokenException(ERR_MISSING_CLAIMS, ex);
        }
    }

    private static int requireIntClaim(Map<String, Object> claims, String key) throws TokenException {
        long val = requireLongClaim(claims, key);
        if (val < Integer.MIN_VALUE || val > Integer.MAX_VALUE) {
            throw new TokenException(ERR_MISSING_CLAIMS);
        }
        return (int) val;
    }

    private static long requireLongClaim(Map<String, Object> claims, String key) throws TokenException {
        try {
            return MiniJson.requireLong(claims, key);
        } catch (IllegalArgumentException ex) {
            throw new TokenException(ERR_MISSING_CLAIMS, ex);
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
