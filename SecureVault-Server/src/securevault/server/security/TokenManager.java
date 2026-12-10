package securevault.server.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.common.security.ReadOnceBytes;

/**
 * Manejador de tokens de sesión con formato {@code Header.Payload.Signature}
 * firmado con {@code HmacSHA256} y verificado en tiempo constante.
 */
public final class TokenManager implements AutoCloseable {

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final String HEADER_ALG_VALUE = "HS256";
    private static final String HEADER_TYP_VALUE = "SVT";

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
    private static final long MILLIS_PER_SECOND = 1000L;
    private static final long MAX_CLOCK_SKEW_SEC = 5L;
    private static final byte WIPE_BYTE = 0;

    private static final String JSON_OPEN = "{";
    private static final String JSON_CLOSE = "}";
    private static final String JSON_COLON = ":";
    private static final String JSON_COMMA = ",";
    private static final String JSON_QUOTE = "\"";
    private static final String BACKSLASH = "\\";
    private static final String ESCAPED_BACKSLASH = "\\\\";
    private static final String ESCAPED_QUOTE = "\\\"";

    private static final String HEADER_JSON = JSON_OPEN
            + JSON_QUOTE + CLAIM_ALG + JSON_QUOTE + JSON_COLON + JSON_QUOTE + HEADER_ALG_VALUE + JSON_QUOTE + JSON_COMMA
            + JSON_QUOTE + CLAIM_TYP + JSON_QUOTE + JSON_COLON + JSON_QUOTE + HEADER_TYP_VALUE + JSON_QUOTE
            + JSON_CLOSE;

    private static final Pattern JSON_FIELD_PATTERN = Pattern.compile(
            "\"([a-zA-Z0-9_]+)\"\\s*:\\s*(?:\"((?:\\\\.|[^\"\\\\])*)\"|(-?\\d+))"
    );
    private static final int GROUP_KEY = 1;
    private static final int GROUP_STRING_VAL = 2;
    private static final int GROUP_NUMERIC_VAL = 3;

    private static final String PART_NAME_HEADER = "Header";
    private static final String PART_NAME_PAYLOAD = "Payload";

    private static final String ERR_KEY_TOO_SHORT = "La llave de firma de tokens debe tener al menos 32 bytes.";
    private static final String ERR_INVALID_ISSUE_ARGS = "Parámetros inválidos para emitir token.";
    private static final String ERR_EMPTY_TOKEN = "Token vacío o nulo.";
    private static final String ERR_INVALID_FORMAT = "Formato de token inválido.";
    private static final String ERR_MALFORMED_SIGNATURE = "Firma de token mal codificada.";
    private static final String ERR_INVALID_SIGNATURE = "Firma de token inválida.";
    private static final String ERR_UNSUPPORTED_HEADER = "Cabecera de token no soportada.";
    private static final String ERR_MISSING_CLAIMS = "Claims obligatorios ausentes o inválidos.";
    private static final String ERR_EXPIRED_TOKEN = "Token expirado.";
    private static final String ERR_INVALID_IAT = "Fecha de emisión del token inválida.";
    private static final String ERR_HMAC_CALC = "Error interno al calcular firma HMAC del token.";
    private static final String ERR_MANAGER_CLOSED = "TokenManager ya fue cerrado y su llave fue limpiada.";
    private static final String ERR_MALFORMED_JSON = "JSON de token malformado.";
    private static final String ERR_MALFORMED_PART_SUFFIX = " de token mal codificado.";
    private static final String ERR_INVALID_NUMERIC_CLAIM = "Claim numérico inválido: ";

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

    public String issueToken(int userId, String username, String role, long ttlSeconds) throws TokenException {
        ensureOpen();
        if (userId < MIN_VALID_ID || isBlank(username) || isBlank(role) || ttlSeconds < MIN_VALID_TTL_SEC) {
            throw new IllegalArgumentException(ERR_INVALID_ISSUE_ARGS);
        }

        long nowSec = System.currentTimeMillis() / MILLIS_PER_SECOND;
        long expSec = nowSec + ttlSeconds;
        String jti = UUID.randomUUID().toString();

        String payloadJson = JSON_OPEN
                + jsonStringField(CLAIM_JTI, jti) + JSON_COMMA
                + jsonNumberField(CLAIM_SUB, userId) + JSON_COMMA
                + jsonStringField(CLAIM_USERNAME, username) + JSON_COMMA
                + jsonStringField(CLAIM_ROLE, role) + JSON_COMMA
                + jsonNumberField(CLAIM_IAT, nowSec) + JSON_COMMA
                + jsonNumberField(CLAIM_EXP, expSec)
                + JSON_CLOSE;

        String headerB64 = base64UrlEncode(HEADER_JSON.getBytes(StandardCharsets.UTF_8));
        String payloadB64 = base64UrlEncode(payloadJson.getBytes(StandardCharsets.UTF_8));
        String signingInput = headerB64 + TOKEN_SEPARATOR + payloadB64;

        byte[] signature = computeHmac(signingInput.getBytes(StandardCharsets.UTF_8));
        return signingInput + TOKEN_SEPARATOR + base64UrlEncode(signature);
    }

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
        byte[] expectedSig = computeHmac(signingInput.getBytes(StandardCharsets.UTF_8));
        byte[] actualSig;
        try {
            actualSig = Base64.getUrlDecoder().decode(parts[INDEX_SIGNATURE]);
        } catch (IllegalArgumentException ex) {
            throw new TokenException(ERR_MALFORMED_SIGNATURE, ex);
        }

        if (!MessageDigest.isEqual(expectedSig, actualSig)) {
            throw new TokenException(ERR_INVALID_SIGNATURE);
        }

        Map<String, String> headerMap = parseFlatJson(decodeUtf8(parts[INDEX_HEADER], PART_NAME_HEADER));
        if (!HEADER_ALG_VALUE.equals(headerMap.get(CLAIM_ALG))
                || !HEADER_TYP_VALUE.equals(headerMap.get(CLAIM_TYP))) {
            throw new TokenException(ERR_UNSUPPORTED_HEADER);
        }

        Map<String, String> claims = parseFlatJson(decodeUtf8(parts[INDEX_PAYLOAD], PART_NAME_PAYLOAD));
        String jti = claims.get(CLAIM_JTI);
        String username = claims.get(CLAIM_USERNAME);
        String role = claims.get(CLAIM_ROLE);
        int userId = parseIntClaim(claims.get(CLAIM_SUB), CLAIM_SUB);
        long iat = parseLongClaim(claims.get(CLAIM_IAT), CLAIM_IAT);
        long exp = parseLongClaim(claims.get(CLAIM_EXP), CLAIM_EXP);

        if (isBlank(jti) || isBlank(username) || isBlank(role) || userId < MIN_VALID_ID) {
            throw new TokenException(ERR_MISSING_CLAIMS);
        }

        long nowSec = System.currentTimeMillis() / MILLIS_PER_SECOND;
        if (nowSec >= exp) {
            throw new TokenException(ERR_EXPIRED_TOKEN);
        }
        if (iat > nowSec + MAX_CLOCK_SKEW_SEC) {
            throw new TokenException(ERR_INVALID_IAT);
        }

        return new TokenClaims(jti, userId, username, role, iat, exp);
    }

    private byte[] computeHmac(byte[] data) throws TokenException {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(signingKey, HMAC_ALGORITHM));
            return mac.doFinal(data);
        } catch (GeneralSecurityException ex) {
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

    private static String jsonStringField(String key, String value) {
        return JSON_QUOTE + key + JSON_QUOTE + JSON_COLON + JSON_QUOTE + escapeJson(value) + JSON_QUOTE;
    }

    private static String jsonNumberField(String key, long value) {
        return JSON_QUOTE + key + JSON_QUOTE + JSON_COLON + value;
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

    private static Map<String, String> parseFlatJson(String json) throws TokenException {
        if (isBlank(json) || !json.trim().startsWith(JSON_OPEN) || !json.trim().endsWith(JSON_CLOSE)) {
            throw new TokenException(ERR_MALFORMED_JSON);
        }
        Map<String, String> map = new HashMap<>();
        Matcher matcher = JSON_FIELD_PATTERN.matcher(json);
        while (matcher.find()) {
            String key = matcher.group(GROUP_KEY);
            String strVal = matcher.group(GROUP_STRING_VAL);
            String numVal = matcher.group(GROUP_NUMERIC_VAL);
            map.put(key, strVal != null ? unescapeJson(strVal) : numVal);
        }
        return map;
    }

    private static int parseIntClaim(String val, String name) throws TokenException {
        try {
            return Integer.parseInt(val);
        } catch (NumberFormatException ex) {
            throw new TokenException(ERR_INVALID_NUMERIC_CLAIM + name, ex);
        }
    }

    private static long parseLongClaim(String val, String name) throws TokenException {
        try {
            return Long.parseLong(val);
        } catch (NumberFormatException ex) {
            throw new TokenException(ERR_INVALID_NUMERIC_CLAIM + name, ex);
        }
    }

    private static String escapeJson(String value) {
        return value.replace(BACKSLASH, ESCAPED_BACKSLASH).replace(JSON_QUOTE, ESCAPED_QUOTE);
    }

    private static String unescapeJson(String value) {
        return value.replace(ESCAPED_QUOTE, JSON_QUOTE).replace(ESCAPED_BACKSLASH, BACKSLASH);
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
