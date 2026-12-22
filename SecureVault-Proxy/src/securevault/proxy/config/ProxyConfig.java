package securevault.proxy.config;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import securevault.common.net.FrameCodec;
import securevault.common.security.ReadOnceBytes;

/**
 * Proxy configuration loaded exclusively from OS environment variables (zero hardcoded secrets).
 */
public final class ProxyConfig {

    public static final String ENV_PROXY_BIND_HOST = "SECUREVAULT_PROXY_BIND_HOST";
    public static final String ENV_PROXY_PORT = "SECUREVAULT_PROXY_PORT";
    public static final String ENV_TLS_ENABLED = "SECUREVAULT_TLS_ENABLED";
    public static final String ENV_TLS_KEYSTORE_PATH = "SECUREVAULT_TLS_KEYSTORE_PATH";
    public static final String ENV_TLS_KEYSTORE_PASS = "SECUREVAULT_TLS_KEYSTORE_PASS";
    public static final String ENV_CORE_HOST = "SECUREVAULT_CORE_HOST";
    public static final String ENV_CORE_PORT = "SECUREVAULT_CORE_PORT";
    public static final String ENV_ACCESS_KEY_ID = "SECUREVAULT_ACCESS_KEY_ID";
    public static final String ENV_PSK = "SECUREVAULT_PSK";
    public static final String ENV_RATE_LIMIT_MAX_REQ = "SECUREVAULT_RATE_LIMIT_MAX_REQ";
    public static final String ENV_RATE_LIMIT_WINDOW_MS = "SECUREVAULT_RATE_LIMIT_WINDOW_MS";

    private static final String DEFAULT_BIND_HOST = "127.0.0.1";
    private static final int DEFAULT_PROXY_PORT = 8443;
    private static final String DEFAULT_CORE_HOST = "127.0.0.1";
    private static final int DEFAULT_CORE_PORT = 9090;
    private static final int DEFAULT_RATE_LIMIT_MAX_REQ = 20;
    private static final long DEFAULT_RATE_LIMIT_WINDOW_MS = 10_000L;

    private static final int MIN_PORT = 1;
    private static final int MAX_PORT = 65535;
    private static final int MIN_PSK_BYTES = 32;
    private static final int MIN_RATE_LIMIT_MAX_REQ = 1;
    private static final int MAX_RATE_LIMIT_MAX_REQ = 10_000;
    private static final long MIN_RATE_LIMIT_WINDOW_MS = 1_000L;
    private static final long MAX_RATE_LIMIT_WINDOW_MS = 3_600_000L;
    private static final byte WIPE_BYTE = 0;

    private static final String ERR_MISSING_ENV_PREFIX = "Missing required environment variable: ";
    private static final String ERR_MISSING_TLS_ENV =
            "Missing SECUREVAULT_TLS_KEYSTORE_PATH or SECUREVAULT_TLS_KEYSTORE_PASS while TLS is enabled.";
    private static final String ERR_PSK_TOO_SHORT = "SECUREVAULT_PSK must be at least 32 bytes long.";
    private static final String ERR_OUT_OF_RANGE_FMT = "Value out of range [%s,%s]: %s";

    private final String bindHost;
    private final int proxyPort;
    private final boolean tlsEnabled;
    private final String coreHost;
    private final int corePort;
    private final String accessKeyId;
    private final ReadOnceBytes psk;
    private final int maxClientFrameBytes;
    private final int maxM2mFrameBytes;
    private final int rateLimitMaxRequests;
    private final long rateLimitWindowMs;

    private ProxyConfig(
            String bindHost,
            int proxyPort,
            boolean tlsEnabled,
            String coreHost,
            int corePort,
            String accessKeyId,
            ReadOnceBytes psk,
            int maxClientFrameBytes,
            int maxM2mFrameBytes,
            int rateLimitMaxRequests,
            long rateLimitWindowMs) {
        this.bindHost = bindHost;
        this.proxyPort = proxyPort;
        this.tlsEnabled = tlsEnabled;
        this.coreHost = coreHost;
        this.corePort = corePort;
        this.accessKeyId = accessKeyId;
        this.psk = psk;
        this.maxClientFrameBytes = maxClientFrameBytes;
        this.maxM2mFrameBytes = maxM2mFrameBytes;
        this.rateLimitMaxRequests = rateLimitMaxRequests;
        this.rateLimitWindowMs = rateLimitWindowMs;
    }

    public static ProxyConfig fromEnv() {
        String bindHost = orDefault(System.getenv(ENV_PROXY_BIND_HOST), DEFAULT_BIND_HOST);
        int proxyPort = parseIntRange(System.getenv(ENV_PROXY_PORT), DEFAULT_PROXY_PORT, MIN_PORT, MAX_PORT);
        boolean tlsEnabled = parseTlsEnabled(System.getenv(ENV_TLS_ENABLED));
        if (tlsEnabled) {
            String ksPath = System.getenv(ENV_TLS_KEYSTORE_PATH);
            String ksPass = System.getenv(ENV_TLS_KEYSTORE_PASS);
            if (ksPath == null || ksPath.trim().isEmpty() || ksPass == null || ksPass.isEmpty()) {
                throw new IllegalStateException(ERR_MISSING_TLS_ENV);
            }
        }
        String coreHost = orDefault(System.getenv(ENV_CORE_HOST), DEFAULT_CORE_HOST);
        int corePort = parseIntRange(System.getenv(ENV_CORE_PORT), DEFAULT_CORE_PORT, MIN_PORT, MAX_PORT);

        String accessKeyId = requireEnv(ENV_ACCESS_KEY_ID);
        String rawPsk = requireEnv(ENV_PSK);
        byte[] pskBytes = rawPsk.getBytes(StandardCharsets.UTF_8);
        if (pskBytes.length < MIN_PSK_BYTES) {
            Arrays.fill(pskBytes, WIPE_BYTE);
            throw new IllegalStateException(ERR_PSK_TOO_SHORT);
        }
        ReadOnceBytes pskContainer = new ReadOnceBytes(pskBytes);
        Arrays.fill(pskBytes, WIPE_BYTE);

        int rateMax = parseIntRange(
                System.getenv(ENV_RATE_LIMIT_MAX_REQ),
                DEFAULT_RATE_LIMIT_MAX_REQ,
                MIN_RATE_LIMIT_MAX_REQ,
                MAX_RATE_LIMIT_MAX_REQ
        );
        long rateWindow = parseLongRange(
                System.getenv(ENV_RATE_LIMIT_WINDOW_MS),
                DEFAULT_RATE_LIMIT_WINDOW_MS,
                MIN_RATE_LIMIT_WINDOW_MS,
                MAX_RATE_LIMIT_WINDOW_MS
        );

        return new ProxyConfig(
                bindHost,
                proxyPort,
                tlsEnabled,
                coreHost,
                corePort,
                accessKeyId,
                pskContainer,
                FrameCodec.DEFAULT_MAX_CLIENT_FRAME_BYTES,
                FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES,
                rateMax,
                rateWindow
        );
    }

    private static String requireEnv(String name) {
        String val = System.getenv(name);
        if (val == null || val.trim().isEmpty()) {
            throw new IllegalStateException(ERR_MISSING_ENV_PREFIX + name);
        }
        return val.trim();
    }

    private static String orDefault(String val, String fallback) {
        return (val == null || val.trim().isEmpty()) ? fallback : val.trim();
    }

    private static int parseIntRange(String raw, int fallback, int min, int max) {
        if (raw == null || raw.trim().isEmpty()) {
            return fallback;
        }
        int parsed = Integer.parseInt(raw.trim());
        if (parsed < min || parsed > max) {
            throw new IllegalArgumentException(String.format(ERR_OUT_OF_RANGE_FMT, min, max, parsed));
        }
        return parsed;
    }

    private static long parseLongRange(String raw, long fallback, long min, long max) {
        if (raw == null || raw.trim().isEmpty()) {
            return fallback;
        }
        long parsed = Long.parseLong(raw.trim());
        if (parsed < min || parsed > max) {
            throw new IllegalArgumentException(String.format(ERR_OUT_OF_RANGE_FMT, min, max, parsed));
        }
        return parsed;
    }

    private static boolean parseTlsEnabled(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return true;
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        if ("true".equals(normalized)) {
            return true;
        }
        if ("false".equals(normalized)) {
            return false;
        }
        throw new IllegalArgumentException(
                "Invalid boolean for " + ENV_TLS_ENABLED + ": expected true or false.");
    }

    public String getBindHost() {
        return bindHost;
    }

    public int getProxyPort() {
        return proxyPort;
    }

    public boolean isTlsEnabled() {
        return tlsEnabled;
    }

    public String getCoreHost() {
        return coreHost;
    }

    public int getCorePort() {
        return corePort;
    }

    public String getAccessKeyId() {
        return accessKeyId;
    }

    public ReadOnceBytes getPsk() {
        return psk;
    }

    public int getMaxClientFrameBytes() {
        return maxClientFrameBytes;
    }

    public int getMaxM2mFrameBytes() {
        return maxM2mFrameBytes;
    }

    public int getRateLimitMaxRequests() {
        return rateLimitMaxRequests;
    }

    public long getRateLimitWindowMs() {
        return rateLimitWindowMs;
    }
}
