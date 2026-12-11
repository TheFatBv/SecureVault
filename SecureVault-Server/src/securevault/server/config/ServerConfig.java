package securevault.server.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Base64;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.security.ReadOnceBytes;
import securevault.common.security.ReadOnceChars;

/**
 * Core configuration for SecureVault-Server loaded exclusively from OS environment variables.
 */
public final class ServerConfig {

    public static final String ENV_CORE_BIND_HOST = "SECUREVAULT_CORE_BIND_HOST";
    public static final String ENV_CORE_PORT = "SECUREVAULT_CORE_PORT";
    public static final String ENV_ACCESS_KEY_ID = "SECUREVAULT_ACCESS_KEY_ID";
    public static final String ENV_PSK = "SECUREVAULT_PSK";
    public static final String ENV_CORE_PRIVATE_KEY_PATH = "SECUREVAULT_CORE_PRIVATE_KEY_PATH";
    public static final String ENV_CORE_PRIVATE_KEY_B64 = "SECUREVAULT_CORE_PRIVATE_KEY_B64";
    public static final String ENV_TOKEN_SECRET = "SECUREVAULT_TOKEN_SECRET";
    public static final String ENV_TOKEN_TTL_SEC = "SECUREVAULT_TOKEN_TTL_SEC";
    public static final String ENV_DB_URL = "SV_DB_URL";
    public static final String ENV_DB_USER = "SV_DB_USER";
    public static final String ENV_DB_PASS = "SV_DB_PASS";
    public static final String ENV_DATA_KEY_B64 = "SECUREVAULT_DATA_KEY_B64";

    private static final String DEFAULT_BIND_HOST = "127.0.0.1";
    private static final int DEFAULT_CORE_PORT = 9090;
    private static final long DEFAULT_TOKEN_TTL_SEC = 900L;

    private static final int MIN_PORT = 1;
    private static final int MAX_PORT = 65535;
    private static final int MIN_KEY_BYTES = 32;
    private static final long MIN_TOKEN_TTL_SEC = 60L;
    private static final long MAX_TOKEN_TTL_SEC = 86_400L;
    private static final byte WIPE_BYTE = 0;
    private static final char WIPE_CHAR = '\0';

    private static final String PEM_PRIVATE_BEGIN = "-----BEGIN PRIVATE KEY-----";
    private static final String PEM_PRIVATE_END = "-----END PRIVATE KEY-----";

    private static final String ERR_MISSING_ENV_PREFIX = "Missing required environment variable: ";
    private static final String ERR_SECRET_TOO_SHORT = "Secret must be at least 32 bytes long: ";
    private static final String ERR_PORT_OUT_OF_RANGE = "Core port out of range: ";
    private static final String ERR_MISSING_PRIVATE_KEY =
            "Missing SECUREVAULT_CORE_PRIVATE_KEY_PATH or SECUREVAULT_CORE_PRIVATE_KEY_B64.";
    private static final String ERR_DATA_KEY_INVALID =
            "SECUREVAULT_DATA_KEY_B64 must decode to exactly 32 bytes (AES-256).";

    private final String bindHost;
    private final int port;
    private final String accessKeyId;
    private final ReadOnceBytes psk;
    private final PrivateKey corePrivateKey;
    private final ReadOnceBytes tokenSigningKey;
    private final long tokenTtlSeconds;
    private final String dbUrl;
    private final String dbUser;
    private final ReadOnceChars dbPassword;

    private ServerConfig(Builder builder) {
        this.bindHost = builder.bindHost;
        this.port = builder.port;
        this.accessKeyId = builder.accessKeyId;
        this.psk = builder.psk;
        this.corePrivateKey = builder.corePrivateKey;
        this.tokenSigningKey = builder.tokenSigningKey;
        this.tokenTtlSeconds = builder.tokenTtlSeconds;
        this.dbUrl = builder.dbUrl;
        this.dbUser = builder.dbUser;
        this.dbPassword = builder.dbPassword;
    }

    public static ServerConfig fromEnv() throws IOException, CryptoException {
        String bindHost = orDefault(System.getenv(ENV_CORE_BIND_HOST), DEFAULT_BIND_HOST);
        int port = parsePort(System.getenv(ENV_CORE_PORT), DEFAULT_CORE_PORT);
        String accessKeyId = requireEnv(ENV_ACCESS_KEY_ID);

        ReadOnceBytes psk = readSecretBytes(ENV_PSK);
        ReadOnceBytes tokenKey = readSecretBytes(ENV_TOKEN_SECRET);
        long tokenTtl = parseLongRange(
                System.getenv(ENV_TOKEN_TTL_SEC), DEFAULT_TOKEN_TTL_SEC, MIN_TOKEN_TTL_SEC, MAX_TOKEN_TTL_SEC);
        PrivateKey corePrivateKey = loadCorePrivateKey();

        String dbUrl = requireEnv(ENV_DB_URL);
        String dbUser = requireEnv(ENV_DB_USER);
        String rawDbPass = requireEnv(ENV_DB_PASS);
        char[] passChars = rawDbPass.toCharArray();
        ReadOnceChars dbPassword = new ReadOnceChars(passChars);
        Arrays.fill(passChars, WIPE_CHAR);

        return new Builder()
                .bindHost(bindHost)
                .port(port)
                .accessKeyId(accessKeyId)
                .psk(psk)
                .corePrivateKey(corePrivateKey)
                .tokenSigningKey(tokenKey)
                .tokenTtlSeconds(tokenTtl)
                .db(dbUrl, dbUser, dbPassword)
                .build();
    }

    private static ReadOnceBytes readSecretBytes(String envName) {
        String raw = requireEnv(envName);
        byte[] bytes = raw.getBytes(StandardCharsets.UTF_8);
        try {
            if (bytes.length < MIN_KEY_BYTES) {
                throw new IllegalStateException(ERR_SECRET_TOO_SHORT + envName);
            }
            return new ReadOnceBytes(bytes);
        } finally {
            Arrays.fill(bytes, WIPE_BYTE);
        }
    }

    private static PrivateKey loadCorePrivateKey() throws IOException, CryptoException {
        String path = System.getenv(ENV_CORE_PRIVATE_KEY_PATH);
        if (path != null && !path.trim().isEmpty()) {
            byte[] rawBytes = Files.readAllBytes(Paths.get(path.trim()));
            try {
                String asText = new String(rawBytes, StandardCharsets.UTF_8).trim();
                if (asText.contains(PEM_PRIVATE_BEGIN)) {
                    return decodePemOrBase64PrivateKey(asText);
                }
                try {
                    return RsaCryptoUtil.decodePrivateKeyPkcs8(rawBytes);
                } catch (CryptoException derEx) {
                    return decodePemOrBase64PrivateKey(asText);
                }
            } finally {
                Arrays.fill(rawBytes, WIPE_BYTE);
            }
        }
        String b64 = System.getenv(ENV_CORE_PRIVATE_KEY_B64);
        if (b64 != null && !b64.trim().isEmpty()) {
            return decodePemOrBase64PrivateKey(b64);
        }
        throw new IllegalStateException(ERR_MISSING_PRIVATE_KEY);
    }

    private static PrivateKey decodePemOrBase64PrivateKey(String rawKey) throws CryptoException {
        String normalized = rawKey
                .replace(PEM_PRIVATE_BEGIN, "")
                .replace(PEM_PRIVATE_END, "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(normalized);
        try {
            return RsaCryptoUtil.decodePrivateKeyPkcs8(decoded);
        } finally {
            Arrays.fill(decoded, WIPE_BYTE);
        }
    }

    private static String requireEnv(String key) {
        String val = System.getenv(key);
        if (val == null || val.trim().isEmpty()) {
            throw new IllegalStateException(ERR_MISSING_ENV_PREFIX + key);
        }
        return val.trim();
    }

    private static String orDefault(String val, String fallback) {
        return (val == null || val.trim().isEmpty()) ? fallback : val.trim();
    }

    private static int parsePort(String raw, int fallback) {
        if (raw == null || raw.trim().isEmpty()) {
            return fallback;
        }
        int p = Integer.parseInt(raw.trim());
        if (p < MIN_PORT || p > MAX_PORT) {
            throw new IllegalArgumentException(ERR_PORT_OUT_OF_RANGE + p);
        }
        return p;
    }

    private static long parseLongRange(String raw, long fallback, long min, long max) {
        if (raw == null || raw.trim().isEmpty()) {
            return fallback;
        }
        long val = Long.parseLong(raw.trim());
        if (val < min || val > max) {
            throw new IllegalArgumentException("Value out of range [" + min + "," + max + "]: " + val);
        }
        return val;
    }

    public String getBindHost() { return bindHost; }
    public int getPort() { return port; }
    public String getAccessKeyId() { return accessKeyId; }
    public ReadOnceBytes getPsk() { return psk; }
    public PrivateKey getCorePrivateKey() { return corePrivateKey; }
    public ReadOnceBytes getTokenSigningKey() { return tokenSigningKey; }
    public long getTokenTtlSeconds() { return tokenTtlSeconds; }
    public String getDbUrl() { return dbUrl; }
    public String getDbUser() { return dbUser; }
    public ReadOnceChars getDbPassword() { return dbPassword; }

    /**
     * Loads the 256-bit at-rest AES master key from {@link #ENV_DATA_KEY_B64}
     * wrapped in a {@link ReadOnceBytes} container, or returns {@code null} if not set.
     */
    public static ReadOnceBytes loadOptionalDataMasterKeyFromEnv() {
        String rawB64 = System.getenv(ENV_DATA_KEY_B64);
        if (rawB64 == null || rawB64.trim().isEmpty()) {
            return null;
        }
        return decodeDataMasterKey(rawB64.trim());
    }

    /**
     * Strictly loads the 256-bit at-rest AES master key from {@link #ENV_DATA_KEY_B64}.
     */
    public static ReadOnceBytes loadDataMasterKeyFromEnv() {
        return decodeDataMasterKey(requireEnv(ENV_DATA_KEY_B64));
    }

    private static ReadOnceBytes decodeDataMasterKey(String rawB64) {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(rawB64);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException(ERR_DATA_KEY_INVALID, ex);
        }
        try {
            if (decoded.length != AesGcmUtil.AES_KEY_BYTES) {
                throw new IllegalStateException(ERR_DATA_KEY_INVALID);
            }
            return new ReadOnceBytes(decoded);
        } finally {
            Arrays.fill(decoded, WIPE_BYTE);
        }
    }

    private static final class Builder {
        private String bindHost;
        private int port;
        private String accessKeyId;
        private ReadOnceBytes psk;
        private PrivateKey corePrivateKey;
        private ReadOnceBytes tokenSigningKey;
        private long tokenTtlSeconds;
        private String dbUrl;
        private String dbUser;
        private ReadOnceChars dbPassword;

        Builder bindHost(String bindHost) { this.bindHost = bindHost; return this; }
        Builder port(int port) { this.port = port; return this; }
        Builder accessKeyId(String accessKeyId) { this.accessKeyId = accessKeyId; return this; }
        Builder psk(ReadOnceBytes psk) { this.psk = psk; return this; }
        Builder corePrivateKey(PrivateKey corePrivateKey) { this.corePrivateKey = corePrivateKey; return this; }
        Builder tokenSigningKey(ReadOnceBytes tokenSigningKey) { this.tokenSigningKey = tokenSigningKey; return this; }
        Builder tokenTtlSeconds(long tokenTtlSeconds) { this.tokenTtlSeconds = tokenTtlSeconds; return this; }
        Builder db(String dbUrl, String dbUser, ReadOnceChars dbPassword) {
            this.dbUrl = dbUrl;
            this.dbUser = dbUser;
            this.dbPassword = dbPassword;
            return this;
        }

        ServerConfig build() {
            return new ServerConfig(this);
        }
    }
}
