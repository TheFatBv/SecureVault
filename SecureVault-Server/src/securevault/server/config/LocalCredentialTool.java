package securevault.server.config;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Base64;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.server.security.PasswordHashUtil;

/**
 * Local setup utility for generating Core RSA-2048 PEM keypairs, user RSA-2048 signing keys,
 * random 256-bit environment secrets, and PBKDF2WithHmacSHA256 SQL credential hashes
 * without committing plaintext secrets to GitHub.
 * <p>
 * Usage:
 * <ul>
 *   <li>{@code gen-core-keys <outputDir>}</li>
 *   <li>{@code gen-user-keys <username> <outputDir>}</li>
 *   <li>{@code gen-secrets}</li>
 *   <li>{@code hash-password <username> <password>}</li>
 * </ul>
 */
public final class LocalCredentialTool {

    private static final String CMD_GEN_CORE_KEYS = "gen-core-keys";
    private static final String CMD_GEN_USER_KEYS = "gen-user-keys";
    private static final String CMD_GEN_SECRETS = "gen-secrets";
    private static final String CMD_HASH_PASSWORD = "hash-password";
    private static final char WIPE_CHAR = '\0';

    private LocalCredentialTool() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            printUsage();
            return;
        }
        if (CMD_GEN_SECRETS.equals(args[0])) {
            generateSecrets();
        } else if (CMD_GEN_CORE_KEYS.equals(args[0]) && args.length >= 2) {
            generateCoreKeys(Paths.get(args[1]));
        } else if (CMD_GEN_USER_KEYS.equals(args[0]) && args.length >= 3) {
            generateUserKeys(args[1].trim(), Paths.get(args[2]));
        } else if (CMD_HASH_PASSWORD.equals(args[0]) && args.length >= 3) {
            char[] pw = args[2].toCharArray();
            try {
                String salt = PasswordHashUtil.generateSaltBase64();
                String hash = PasswordHashUtil.hashPasswordBase64(pw, salt);
                System.out.printf("UPDATE user_credentials uc JOIN users u ON uc.user_id = u.user_id "
                        + "SET uc.password_hash='%s', uc.password_salt='%s' WHERE u.username='%s';%n",
                        hash, salt, args[1].trim());
            } finally {
                Arrays.fill(pw, WIPE_CHAR);
            }
        } else {
            printUsage();
        }
    }

    private static void printUsage() {
        System.out.println("Usage:");
        System.out.println("  gen-secrets");
        System.out.println("  gen-core-keys <outputDir>");
        System.out.println("  gen-user-keys <username> <outputDir>");
        System.out.println("  hash-password <username> <password>");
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
}
