package securevault.client.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.net.FrameCodec;
import securevault.common.security.ReadOnceChars;

/**
 * Client configuration loaded exclusively from OS environment variables.
 * Follows the same environment convention as {@code ProxyConfig}.
 */
public final class ClientConfig {

    public static final String ENV_PROXY_HOST = "SECUREVAULT_PROXY_HOST";
    public static final String ENV_PROXY_PORT = "SECUREVAULT_PROXY_PORT";
    public static final String ENV_TLS_ENABLED = "SECUREVAULT_TLS_ENABLED";
    public static final String ENV_TLS_TRUSTSTORE_PATH = "SECUREVAULT_TLS_TRUSTSTORE_PATH";
    public static final String ENV_TLS_TRUSTSTORE_PASS = "SECUREVAULT_TLS_TRUSTSTORE_PASS";
    public static final String ENV_CORE_PUBLIC_KEY_PATH = "SECUREVAULT_CORE_PUBLIC_KEY_PATH";
    public static final String ENV_CORE_PUBLIC_KEY_B64 = "SECUREVAULT_CORE_PUBLIC_KEY_B64";
    public static final String ENV_SO_TIMEOUT_MS = "SECUREVAULT_CLIENT_SO_TIMEOUT_MS";

    public static final String DEFAULT_PROXY_HOST = "127.0.0.1";
    public static final int DEFAULT_PROXY_PORT = 8443;
    public static final int DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
    public static final int DEFAULT_SO_TIMEOUT_MS = 15_000;

    private static final int MIN_PORT = 1;
    private static final int MAX_PORT = 65535;
    private static final int MIN_TIMEOUT_MS = 1_000;
    private static final int MAX_TIMEOUT_MS = 60_000;
    private static final char WIPE_CHAR = '\0';

    private static final String PEM_BEGIN = "-----BEGIN PUBLIC KEY-----";
    private static final String PEM_END = "-----END PUBLIC KEY-----";
    private static final String ERR_MISSING_CORE_KEY =
            "Missing SECUREVAULT_CORE_PUBLIC_KEY_PATH or SECUREVAULT_CORE_PUBLIC_KEY_B64.";
    private static final String ERR_MISSING_TLS_TRUSTSTORE =
            "Missing SECUREVAULT_TLS_TRUSTSTORE_PATH or SECUREVAULT_TLS_TRUSTSTORE_PASS while TLS is enabled.";

    private final String proxyHost;
    private final int proxyPort;
    private final boolean tlsEnabled;
    private final String trustStorePath;
    private final ReadOnceChars trustStorePassword;
    private final PublicKey corePublicKey;
    private final int connectTimeoutMs;
    private final int soTimeoutMs;
    private final int maxFrameBytes;

    private ClientConfig(Builder builder) {
        this.proxyHost = builder.proxyHost;
        this.proxyPort = builder.proxyPort;
        this.tlsEnabled = builder.tlsEnabled;
        this.trustStorePath = builder.trustStorePath;
        this.trustStorePassword = builder.trustStorePassword;
        this.corePublicKey = builder.corePublicKey;
        this.connectTimeoutMs = builder.connectTimeoutMs;
        this.soTimeoutMs = builder.soTimeoutMs;
        this.maxFrameBytes = builder.maxFrameBytes;
    }

    public static ClientConfig fromEnv() throws IOException, CryptoException {
        String host = orDefault(System.getenv(ENV_PROXY_HOST), DEFAULT_PROXY_HOST);
        int port = parseIntRange(System.getenv(ENV_PROXY_PORT), DEFAULT_PROXY_PORT, MIN_PORT, MAX_PORT);
        boolean tlsEnabled = parseTlsEnabled(System.getenv(ENV_TLS_ENABLED));
        int soTimeout = parseIntRange(
                System.getenv(ENV_SO_TIMEOUT_MS), DEFAULT_SO_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);

        Builder builder = new Builder(loadCorePublicKey())
                .proxyHost(host)
                .proxyPort(port)
                .soTimeoutMs(soTimeout);

        if (tlsEnabled) {
            String tsPath = System.getenv(ENV_TLS_TRUSTSTORE_PATH);
            String rawTsPass = System.getenv(ENV_TLS_TRUSTSTORE_PASS);
            if (isBlank(tsPath) || rawTsPass == null || rawTsPass.isEmpty()) {
                throw new IllegalStateException(ERR_MISSING_TLS_TRUSTSTORE);
            }
            char[] passChars = rawTsPass.toCharArray();
            ReadOnceChars tsPass = new ReadOnceChars(passChars);
            Arrays.fill(passChars, WIPE_CHAR);
            builder.tls(tsPath.trim(), tsPass);
        }

        return builder.build();
    }

    private static PublicKey loadCorePublicKey() throws IOException, CryptoException {
        String path = System.getenv(ENV_CORE_PUBLIC_KEY_PATH);
        if (!isBlank(path)) {
            byte[] fileBytes = Files.readAllBytes(Paths.get(path.trim()));
            String asText = new String(fileBytes, StandardCharsets.UTF_8).trim();
            if (asText.contains(PEM_BEGIN)) {
                return decodePemOrBase64PublicKey(asText);
            }
            try {
                return RsaCryptoUtil.decodePublicKeyX509(fileBytes);
            } catch (CryptoException derEx) {
                return decodePemOrBase64PublicKey(asText);
            }
        }
        String b64 = System.getenv(ENV_CORE_PUBLIC_KEY_B64);
        if (!isBlank(b64)) {
            return decodePemOrBase64PublicKey(b64);
        }
        throw new IllegalStateException(ERR_MISSING_CORE_KEY);
    }

    public static PublicKey decodePemOrBase64PublicKey(String rawKey) throws CryptoException {
        String normalized = rawKey
                .replace(PEM_BEGIN, "")
                .replace(PEM_END, "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(normalized);
        return RsaCryptoUtil.decodePublicKeyX509(decoded);
    }

    private static String orDefault(String val, String fallback) {
        return isBlank(val) ? fallback : val.trim();
    }

    private static int parseIntRange(String raw, int fallback, int min, int max) {
        if (isBlank(raw)) {
            return fallback;
        }
        int parsed = Integer.parseInt(raw.trim());
        if (parsed < min || parsed > max) {
            throw new IllegalArgumentException("Value out of range [" + min + "," + max + "]: " + parsed);
        }
        return parsed;
    }

    private static boolean parseTlsEnabled(String raw) {
        if (isBlank(raw)) {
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

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }

    public String getProxyHost() {
        return proxyHost;
    }

    public int getProxyPort() {
        return proxyPort;
    }

    public boolean isTlsEnabled() {
        return tlsEnabled;
    }

    public String getTrustStorePath() {
        return trustStorePath;
    }

    public ReadOnceChars getTrustStorePassword() {
        return trustStorePassword;
    }

    public PublicKey getCorePublicKey() {
        return corePublicKey;
    }

    public int getConnectTimeoutMs() {
        return connectTimeoutMs;
    }

    public int getSoTimeoutMs() {
        return soTimeoutMs;
    }

    public int getMaxFrameBytes() {
        return maxFrameBytes;
    }

    /**
     * Builder for {@link ClientConfig} avoiding multi-parameter constructors.
     */
    public static final class Builder {

        private final PublicKey corePublicKey;
        private String proxyHost = DEFAULT_PROXY_HOST;
        private int proxyPort = DEFAULT_PROXY_PORT;
        private boolean tlsEnabled = false;
        private String trustStorePath;
        private ReadOnceChars trustStorePassword;
        private int connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS;
        private int soTimeoutMs = DEFAULT_SO_TIMEOUT_MS;
        private int maxFrameBytes = FrameCodec.DEFAULT_MAX_CLIENT_FRAME_BYTES;

        public Builder(PublicKey corePublicKey) {
            if (corePublicKey == null) {
                throw new IllegalArgumentException("Core RSA public key cannot be null.");
            }
            this.corePublicKey = corePublicKey;
        }

        public Builder proxyHost(String proxyHost) {
            this.proxyHost = proxyHost;
            return this;
        }

        public Builder proxyPort(int proxyPort) {
            this.proxyPort = proxyPort;
            return this;
        }

        public Builder tls(String trustStorePath, ReadOnceChars trustStorePassword) {
            this.tlsEnabled = true;
            this.trustStorePath = trustStorePath;
            this.trustStorePassword = trustStorePassword;
            return this;
        }

        public Builder connectTimeoutMs(int connectTimeoutMs) {
            this.connectTimeoutMs = connectTimeoutMs;
            return this;
        }

        public Builder soTimeoutMs(int soTimeoutMs) {
            this.soTimeoutMs = soTimeoutMs;
            return this;
        }

        public Builder maxFrameBytes(int maxFrameBytes) {
            this.maxFrameBytes = maxFrameBytes;
            return this;
        }

        public ClientConfig build() {
            return new ClientConfig(this);
        }
    }
}
