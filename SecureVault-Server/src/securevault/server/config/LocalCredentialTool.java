package securevault.server.config;

import java.io.BufferedReader;
import java.io.Console;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.server.security.PasswordHashUtil;

/**
 * Local setup utility for generating Core RSA-2048 PEM keypairs, user RSA-2048 PKCS#12
 * keystores, TLS 1.2 Proxy/Client keystores (with SAN), random 256-bit environment secrets,
 * and PBKDF2WithHmacSHA256 SQL credential hashes without committing plaintext secrets or
 * passing passwords on command-line arguments.
 * <p>
 * Usage:
 * <ul>
 *   <li>{@code gen-secrets}</li>
 *   <li>{@code gen-core-keys <outputDir>}</li>
 *   <li>{@code gen-user-keys <username> <outputDir>}</li>
 *   <li>{@code gen-user-p12 <username> <outputDir>}</li>
 *   <li>{@code gen-tls-keystores <outputDir> <proxyHost>}</li>
 *   <li>{@code hash-password <username>} (reads password from console/stdin)</li>
 * </ul>
 */
public final class LocalCredentialTool {

    private static final String CMD_GEN_CORE_KEYS = "gen-core-keys";
    private static final String CMD_GEN_USER_KEYS = "gen-user-keys";
    private static final String CMD_GEN_USER_P12 = "gen-user-p12";
    private static final String CMD_GEN_TLS_KEYSTORES = "gen-tls-keystores";
    private static final String CMD_GEN_SECRETS = "gen-secrets";
    private static final String CMD_HASH_PASSWORD = "hash-password";
    private static final String ENV_KEYTOOL_PASS = "SV_KEYTOOL_PASS";
    private static final int MIN_KEYSTORE_PASSWORD_LEN = 8;
    private static final int RSA_BITS = 2048;
    private static final int CERT_VALIDITY_DAYS = 365;
    private static final char WIPE_CHAR = '\0';

    private static final Pattern SAFE_USERNAME = Pattern.compile("^[a-zA-Z0-9._-]{3,50}$");
    private static final Pattern SAFE_HOST = Pattern.compile("^[a-zA-Z0-9.:\\-]{1,128}$");
    private static final Pattern DIGITS_AND_DOTS = Pattern.compile("^[0-9.]+$");
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9a-fA-F:.]+$");
    private static BufferedReader stdinReader;

    private LocalCredentialTool() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            printUsage();
            return;
        }
        String cmd = args[0];
        if (CMD_GEN_SECRETS.equals(cmd)) {
            generateSecrets();
        } else if (CMD_GEN_CORE_KEYS.equals(cmd) && args.length >= 2) {
            generateCoreKeys(Paths.get(args[1]));
        } else if (CMD_GEN_USER_KEYS.equals(cmd) && args.length >= 3) {
            generateUserKeys(requireSafeUsername(args[1]), Paths.get(args[2]));
        } else if (CMD_GEN_USER_P12.equals(cmd) && args.length >= 3) {
            generateUserPkcs12(requireSafeUsername(args[1]), Paths.get(args[2]));
        } else if (CMD_GEN_TLS_KEYSTORES.equals(cmd) && args.length >= 3) {
            generateTlsKeystores(Paths.get(args[1]), requireSafeHost(args[2]));
        } else if (CMD_HASH_PASSWORD.equals(cmd) && args.length >= 2) {
            if (args.length >= 3) {
                throw new IllegalArgumentException(
                        "Do not pass passwords in command-line arguments. "
                        + "Run: hash-password <username> and enter it via console/stdin.");
            }
            hashPasswordInteractive(requireSafeUsername(args[1]));
        } else {
            printUsage();
        }
    }

    private static void printUsage() {
        System.out.println("Usage:");
        System.out.println("  gen-secrets");
        System.out.println("  gen-core-keys <outputDir>");
        System.out.println("  gen-user-keys <username> <outputDir>");
        System.out.println("  gen-user-p12 <username> <outputDir>");
        System.out.println("  gen-tls-keystores <outputDir> <proxyHost>");
        System.out.println("  hash-password <username>   (reads password from console/stdin)");
    }

    private static void hashPasswordInteractive(String username) throws Exception {
        char[] pw = readPassword("Enter password for " + username + ": ");
        try {
            if (pw.length == 0) {
                throw new IllegalArgumentException("Password cannot be empty.");
            }
            String salt = PasswordHashUtil.generateSaltBase64();
            String hash = PasswordHashUtil.hashPasswordBase64(pw, salt);
            System.out.printf("UPDATE user_credentials uc JOIN users u ON uc.user_id = u.user_id "
                    + "SET uc.password_hash='%s', uc.password_salt='%s' WHERE u.username='%s';%n",
                    hash, salt, username);
        } finally {
            Arrays.fill(pw, WIPE_CHAR);
        }
    }

    private static void generateSecrets() throws Exception {
        byte[] psk = AesGcmUtil.generateRandomKey();
        byte[] tokenSecret = AesGcmUtil.generateRandomKey();
        byte[] dataKey = AesGcmUtil.generateRandomKey();
        try {
            System.out.println("# Export these environment variables locally (DO NOT COMMIT):");
            System.out.println("SECUREVAULT_PSK=" + Base64.getEncoder().encodeToString(psk));
            System.out.println("SECUREVAULT_TOKEN_SECRET=" + Base64.getEncoder().encodeToString(tokenSecret));
            System.out.println("SECUREVAULT_DATA_KEY_B64=" + Base64.getEncoder().encodeToString(dataKey));
        } finally {
            AesGcmUtil.wipe(psk);
            AesGcmUtil.wipe(tokenSecret);
            AesGcmUtil.wipe(dataKey);
        }
    }

    private static void generateCoreKeys(Path dir) throws Exception {
        Files.createDirectories(dir);
        KeyPair kp = RsaCryptoUtil.generateKeyPair();
        String pubPem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(kp.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----\n";
        String privPem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(kp.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n";

        Path pubFile = dir.resolve("core_public.pem");
        Path privFile = dir.resolve("core_private.pem");
        Files.write(pubFile, pubPem.getBytes(StandardCharsets.UTF_8));
        Files.write(privFile, privPem.getBytes(StandardCharsets.UTF_8));
        System.out.println("Core public key:  " + pubFile.toAbsolutePath());
        System.out.println("Core private key: " + privFile.toAbsolutePath());
    }

    private static void generateUserKeys(String username, Path dir) throws Exception {
        Files.createDirectories(dir);
        KeyPair kp = RsaCryptoUtil.generateKeyPair();
        Path privDer = dir.resolve(username + "_private.der");
        byte[] privBytes = kp.getPrivate().getEncoded();
        try {
            Files.write(privDer, privBytes);
        } finally {
            AesGcmUtil.wipe(privBytes);
        }
        String pubB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        System.out.println("Local private key (.der): " + privDer.toAbsolutePath());
        System.out.printf("UPDATE user_credentials uc JOIN users u ON uc.user_id = u.user_id "
                + "SET uc.rsa_public_key='%s' WHERE u.username='%s';%n", pubB64, username);
    }

    private static void generateUserPkcs12(String username, Path dir) throws Exception {
        Files.createDirectories(dir);
        Path p12File = dir.resolve(username + ".p12");
        if (Files.exists(p12File)) {
            throw new IllegalStateException("Target PKCS#12 keystore already exists: " + p12File.toAbsolutePath());
        }
        char[] password = readPassword("Enter PKCS#12 password for " + username + " (min 8 chars): ");
        try {
            requireMinLength(password, MIN_KEYSTORE_PASSWORD_LEN, "PKCS#12 password");
            String keytool = resolveKeytoolExecutable();
            runKeytool(keytool, password,
                    "-genkeypair",
                    "-alias", username,
                    "-keyalg", "RSA",
                    "-keysize", String.valueOf(RSA_BITS),
                    "-sigalg", "SHA256withRSA",
                    "-validity", String.valueOf(CERT_VALIDITY_DAYS),
                    "-storetype", "PKCS12",
                    "-keystore", p12File.toAbsolutePath().toString(),
                    "-storepass:env", ENV_KEYTOOL_PASS,
                    "-keypass:env", ENV_KEYTOOL_PASS,
                    "-dname", "CN=" + username + ",OU=SecureVault,O=UV,C=MX");

            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (FileInputStream fis = new FileInputStream(p12File.toFile())) {
                ks.load(fis, password);
            }
            Certificate cert = ks.getCertificate(username);
            if (cert == null) {
                throw new IllegalStateException("Generated keystore is missing alias: " + username);
            }
            String pubB64 = Base64.getEncoder().encodeToString(cert.getPublicKey().getEncoded());
            System.out.println("Local encrypted PKCS#12 keystore: " + p12File.toAbsolutePath());
            System.out.printf("UPDATE user_credentials uc JOIN users u ON uc.user_id = u.user_id "
                    + "SET uc.rsa_public_key='%s' WHERE u.username='%s';%n", pubB64, username);
        } finally {
            Arrays.fill(password, WIPE_CHAR);
        }
    }

    private static void generateTlsKeystores(Path dir, String proxyHost) throws Exception {
        Files.createDirectories(dir);
        Path proxyKs = dir.resolve("proxy_tls.p12");
        Path clientTs = dir.resolve("client_truststore.p12");
        if (Files.exists(proxyKs) || Files.exists(clientTs)) {
            throw new IllegalStateException(
                    "Target TLS keystore/truststore already exists in: " + dir.toAbsolutePath());
        }
        String san = buildSanExtension(proxyHost);
        Path tempCer = Files.createTempFile(dir, "sv_proxy_tls_", ".cer");
        boolean completed = false;

        char[] ksPass = readPassword("Enter Proxy TLS keystore password (min 8 chars): ");
        char[] tsPass = null;
        try {
            requireMinLength(ksPass, MIN_KEYSTORE_PASSWORD_LEN, "Proxy TLS keystore password");
            tsPass = readPassword("Enter Client TLS truststore password (min 8 chars): ");
            requireMinLength(tsPass, MIN_KEYSTORE_PASSWORD_LEN, "Client TLS truststore password");

            String keytool = resolveKeytoolExecutable();

            runKeytool(keytool, ksPass,
                    "-genkeypair",
                    "-alias", "securevault-proxy",
                    "-keyalg", "RSA",
                    "-keysize", String.valueOf(RSA_BITS),
                    "-sigalg", "SHA256withRSA",
                    "-validity", String.valueOf(CERT_VALIDITY_DAYS),
                    "-storetype", "PKCS12",
                    "-keystore", proxyKs.toAbsolutePath().toString(),
                    "-storepass:env", ENV_KEYTOOL_PASS,
                    "-keypass:env", ENV_KEYTOOL_PASS,
                    "-dname", "CN=" + proxyHost + ",OU=SecureVault-Proxy,O=UV,C=MX",
                    "-ext", san);

            runKeytool(keytool, ksPass,
                    "-exportcert",
                    "-rfc",
                    "-alias", "securevault-proxy",
                    "-keystore", proxyKs.toAbsolutePath().toString(),
                    "-storetype", "PKCS12",
                    "-storepass:env", ENV_KEYTOOL_PASS,
                    "-file", tempCer.toAbsolutePath().toString());

            runKeytool(keytool, tsPass,
                    "-importcert",
                    "-noprompt",
                    "-alias", "securevault-proxy",
                    "-storetype", "PKCS12",
                    "-keystore", clientTs.toAbsolutePath().toString(),
                    "-storepass:env", ENV_KEYTOOL_PASS,
                    "-file", tempCer.toAbsolutePath().toString());

            completed = true;
            System.out.println("Proxy TLS keystore:     " + proxyKs.toAbsolutePath());
            System.out.println("Client TLS truststore:  " + clientTs.toAbsolutePath());
            System.out.println("Configured SAN:         " + san);
        } finally {
            Files.deleteIfExists(tempCer);
            if (!completed) {
                Files.deleteIfExists(proxyKs);
                Files.deleteIfExists(clientTs);
            }
            Arrays.fill(ksPass, WIPE_CHAR);
            if (tsPass != null) {
                Arrays.fill(tsPass, WIPE_CHAR);
            }
        }
    }

    private static String buildSanExtension(String proxyHost) {
        StringBuilder sb = new StringBuilder("SAN=IP:127.0.0.1,DNS:localhost");
        if (!"127.0.0.1".equals(proxyHost) && !"localhost".equalsIgnoreCase(proxyHost)) {
            if (proxyHost.indexOf(':') >= 0) {
                if (!isValidIpv6Literal(proxyHost)) {
                    throw new IllegalArgumentException("Invalid IPv6 proxy host: " + proxyHost);
                }
                sb.append(",IP:").append(proxyHost);
            } else if (DIGITS_AND_DOTS.matcher(proxyHost).matches()) {
                if (!isStrictIpv4(proxyHost)) {
                    throw new IllegalArgumentException("Invalid IPv4 proxy host: " + proxyHost);
                }
                sb.append(",IP:").append(proxyHost);
            } else {
                sb.append(",DNS:").append(proxyHost);
            }
        }
        return sb.toString();
    }

    private static boolean isStrictIpv4(String candidate) {
        String[] octets = candidate.split("\\.", -1);
        if (octets.length != 4) {
            return false;
        }
        for (String octet : octets) {
            if (octet.isEmpty() || octet.length() > 3) {
                return false;
            }
            if (octet.length() > 1 && octet.charAt(0) == '0') {
                return false;
            }
            int val = Integer.parseInt(octet);
            if (val < 0 || val > 255) {
                return false;
            }
        }
        return true;
    }

    private static boolean isValidIpv6Literal(String candidate) {
        if (!IPV6_CHARS.matcher(candidate).matches()) {
            return false;
        }
        try {
            return InetAddress.getByName(candidate) instanceof Inet6Address;
        } catch (UnknownHostException ex) {
            return false;
        }
    }

    private static void runKeytool(String keytoolPath, char[] envPassword, String... keytoolArgs)
            throws IOException, InterruptedException {
        String[] command = new String[keytoolArgs.length + 1];
        command[0] = keytoolPath;
        System.arraycopy(keytoolArgs, 0, command, 1, keytoolArgs.length);

        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        // ProcessBuilder.environment() requires String; password is never placed on argv.
        pb.environment().put(ENV_KEYTOOL_PASS, new String(envPassword));

        Process proc = pb.start();
        StringBuilder output = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append(System.lineSeparator());
            }
        }
        int exit = proc.waitFor();
        if (exit != 0) {
            throw new IllegalStateException("keytool failed (exit=" + exit + "): " + output.toString().trim());
        }
    }

    private static String resolveKeytoolExecutable() {
        String exeName = System.getProperty("os.name").toLowerCase().contains("win")
                ? "keytool.exe"
                : "keytool";
        Path javaHome = Paths.get(System.getProperty("java.home"));
        Path direct = javaHome.resolve("bin").resolve(exeName);
        if (Files.isExecutable(direct)) {
            return direct.toAbsolutePath().toString();
        }
        Path parent = javaHome.getParent();
        if (parent != null) {
            Path jdkBin = parent.resolve("bin").resolve(exeName);
            if (Files.isExecutable(jdkBin)) {
                return jdkBin.toAbsolutePath().toString();
            }
        }
        return exeName;
    }

    private static char[] readPassword(String prompt) throws IOException {
        Console console = System.console();
        if (console != null) {
            char[] entered = console.readPassword("%s", prompt);
            if (entered == null) {
                throw new IOException("No password provided on console.");
            }
            return entered;
        }
        System.out.print(prompt);
        System.out.flush();
        if (stdinReader == null) {
            stdinReader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        }
        String line = stdinReader.readLine();
        if (line == null) {
            throw new IOException("No password provided on stdin.");
        }
        return line.toCharArray();
    }

    private static void requireMinLength(char[] password, int minLen, String label) {
        if (password == null || password.length < minLen) {
            throw new IllegalArgumentException(label + " must be at least " + minLen + " characters long.");
        }
    }

    private static String requireSafeUsername(String raw) {
        String trimmed = raw == null ? "" : raw.trim();
        if (!SAFE_USERNAME.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Invalid username format.");
        }
        return trimmed;
    }

    private static String requireSafeHost(String raw) {
        String trimmed = raw == null ? "" : raw.trim();
        if (!SAFE_HOST.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Invalid proxy host format.");
        }
        return trimmed;
    }
}
