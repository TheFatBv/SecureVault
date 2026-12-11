package securevault.server.config;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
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
    public static final String ENV_DB_URL = "SV_DB_URL";
    public static final String ENV_DB_USER = "SV_DB_USER";
    public static final String ENV_DB_PASS = "SV_DB_PASS";

    private static final String DEFAULT_BIND_HOST = "127.0.0.1";
    private static final int DEFAULT_CORE_PORT = 9090;

    private static final int MIN_PORT = 1;
    private static final int MAX_PORT = 65535;
    private static final int MIN_PSK_BYTES = 32;
    private static final byte WIPE_BYTE = 0;
    private static final char WIPE_CHAR = '\0';

    private static final String ERR_MISSING_ENV_PREFIX = "Missing required environment variable: ";
    private static final String ERR_PSK_TOO_SHORT = "SECUREVAULT_PSK must be at least 32 bytes long.";
    private static final String ERR_PORT_OUT_OF_RANGE = "Core port out of range: ";

    private final String bindHost;
    private final int port;
    private final String accessKeyId;
    private final ReadOnceBytes psk;
    private final String dbUrl;
    private final String dbUser;
    private final ReadOnceChars dbPassword;

    private ServerConfig(
            String bindHost,
            int port,
            String accessKeyId,
            ReadOnceBytes psk,
            String dbUrl,
            String dbUser,
            ReadOnceChars dbPassword) {
        this.bindHost = bindHost;
        this.port = port;
        this.accessKeyId = accessKeyId;
        this.psk = psk;
        this.dbUrl = dbUrl;
        this.dbUser = dbUser;
        this.dbPassword = dbPassword;
    }

    public static ServerConfig fromEnv() {
        String bindHost = orDefault(System.getenv(ENV_CORE_BIND_HOST), DEFAULT_BIND_HOST);
        int port = parsePort(System.getenv(ENV_CORE_PORT), DEFAULT_CORE_PORT);
        String accessKeyId = requireEnv(ENV_ACCESS_KEY_ID);

        String rawPsk = requireEnv(ENV_PSK);
        byte[] pskBytes = rawPsk.getBytes(StandardCharsets.UTF_8);
        if (pskBytes.length < MIN_PSK_BYTES) {
            Arrays.fill(pskBytes, WIPE_BYTE);
            throw new IllegalStateException(ERR_PSK_TOO_SHORT);
        }
        ReadOnceBytes psk = new ReadOnceBytes(pskBytes);
        Arrays.fill(pskBytes, WIPE_BYTE);

        String dbUrl = requireEnv(ENV_DB_URL);
        String dbUser = requireEnv(ENV_DB_USER);
        String rawDbPass = requireEnv(ENV_DB_PASS);
        char[] passChars = rawDbPass.toCharArray();
        ReadOnceChars dbPassword = new ReadOnceChars(passChars);
        Arrays.fill(passChars, WIPE_CHAR);

        return new ServerConfig(bindHost, port, accessKeyId, psk, dbUrl, dbUser, dbPassword);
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

    public String getBindHost() {
        return bindHost;
    }

    public int getPort() {
        return port;
    }

    public String getAccessKeyId() {
        return accessKeyId;
    }

    public ReadOnceBytes getPsk() {
        return psk;
    }

    public String getDbUrl() {
        return dbUrl;
    }

    public String getDbUser() {
        return dbUser;
    }

    public ReadOnceChars getDbPassword() {
        return dbPassword;
    }
}
