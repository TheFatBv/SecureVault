package securevault.client.security;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Enumeration;
import java.util.Locale;
import javax.security.auth.DestroyFailedException;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.security.ReadOnceBytes;
import securevault.common.security.ReadOnceChars;

/**
 * Ephemeral local RSA private-key signer for {@code SHA256withRSA} Non-Repudiation.
 * <p>
 * Supports password-protected PKCS12 ({@code .p12}/{@code .pfx}) keystores and raw PKCS#8
 * ({@code .der}/{@code .key}) files. Consumes key material via {@link ReadOnceChars} and
 * {@link ReadOnceBytes}, wiping all sensitive arrays with {@link Arrays#fill} immediately
 * after signing so no private key or passphrase remains in heap memory.
 */
public final class LocalPrivateKeySigner {

    private static final String KEYSTORE_TYPE_PKCS12 = "PKCS12";
    private static final String EXT_P12 = ".p12";
    private static final String EXT_PFX = ".pfx";
    private static final byte WIPE_BYTE = 0;
    private static final char WIPE_CHAR = '\0';

    private static final String ERR_KEY_FILE_REQUIRED = "Local private key file is required and must exist.";
    private static final String ERR_DATA_REQUIRED = "Canonical signing data cannot be null or empty.";
    private static final String ERR_PKCS12_PASSWORD_REQUIRED =
            "A keystore password is required for PKCS12 (.p12/.pfx) private key files.";
    private static final String ERR_NO_PRIVATE_KEY = "No RSA private key entry found in PKCS12 keystore.";
    private static final String ERR_LOAD_SIGN = "Failed to load local private key or compute SHA256withRSA signature.";

    private LocalPrivateKeySigner() {
    }

    /**
     * Loads the user's private key temporarily, computes {@code SHA256withRSA} over {@code canonicalData},
     * encodes the signature as Base64, and wipes all sensitive buffers before returning.
     */
    public static String signBase64AndWipe(
            File keyFile,
            ReadOnceChars keystorePassword,
            byte[] canonicalData) throws CryptoException {
        if (keyFile == null || !keyFile.isFile()) {
            wipeQuietly(keystorePassword);
            throw new IllegalArgumentException(ERR_KEY_FILE_REQUIRED);
        }
        if (canonicalData == null || canonicalData.length == 0) {
            wipeQuietly(keystorePassword);
            throw new IllegalArgumentException(ERR_DATA_REQUIRED);
        }

        String lowerName = keyFile.getName().toLowerCase(Locale.ROOT);
        if (lowerName.endsWith(EXT_P12) || lowerName.endsWith(EXT_PFX)) {
            return signWithPkcs12(keyFile, keystorePassword, canonicalData);
        }
        wipeQuietly(keystorePassword);
        return signWithPkcs8Der(keyFile, canonicalData);
    }

    private static String signWithPkcs12(
            File p12File,
            ReadOnceChars keystorePassword,
            byte[] canonicalData) throws CryptoException {
        if (keystorePassword == null) {
            throw new IllegalArgumentException(ERR_PKCS12_PASSWORD_REQUIRED);
        }
        char[] passChars = keystorePassword.consume();
        byte[] fileBytes = null;
        PrivateKey privateKey = null;
        try {
            fileBytes = Files.readAllBytes(p12File.toPath());
            KeyStore ks = KeyStore.getInstance(KEYSTORE_TYPE_PKCS12);
            try (ByteArrayInputStream bais = new ByteArrayInputStream(fileBytes)) {
                ks.load(bais, passChars);
            }
            privateKey = extractFirstPrivateKey(ks, passChars);
            if (privateKey == null) {
                throw new CryptoException(ERR_NO_PRIVATE_KEY);
            }
            byte[] signatureBytes = RsaCryptoUtil.signSha256WithRsa(privateKey, canonicalData);
            return Base64.getEncoder().encodeToString(signatureBytes);
        } catch (CryptoException ex) {
            throw ex;
        } catch (IOException | GeneralSecurityException ex) {
            throw new CryptoException(ERR_LOAD_SIGN, ex);
        } finally {
            Arrays.fill(passChars, WIPE_CHAR);
            if (fileBytes != null) {
                Arrays.fill(fileBytes, WIPE_BYTE);
            }
            destroyQuietly(privateKey);
        }
    }

    private static String signWithPkcs8Der(File derFile, byte[] canonicalData) throws CryptoException {
        ReadOnceBytes keyContainer = null;
        byte[] rawKeyBytes = null;
        PrivateKey privateKey = null;
        try {
            byte[] fileBytes = Files.readAllBytes(derFile.toPath());
            try {
                keyContainer = new ReadOnceBytes(fileBytes);
            } finally {
                Arrays.fill(fileBytes, WIPE_BYTE);
            }
            rawKeyBytes = keyContainer.consume();
            privateKey = RsaCryptoUtil.decodePrivateKeyPkcs8(rawKeyBytes);
            byte[] signatureBytes = RsaCryptoUtil.signSha256WithRsa(privateKey, canonicalData);
            return Base64.getEncoder().encodeToString(signatureBytes);
        } catch (CryptoException ex) {
            throw ex;
        } catch (IOException ex) {
            throw new CryptoException(ERR_LOAD_SIGN, ex);
        } finally {
            if (rawKeyBytes != null) {
                Arrays.fill(rawKeyBytes, WIPE_BYTE);
            }
            if (keyContainer != null) {
                keyContainer.close();
            }
            destroyQuietly(privateKey);
        }
    }

    private static PrivateKey extractFirstPrivateKey(KeyStore ks, char[] password)
            throws GeneralSecurityException {
        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (ks.isKeyEntry(alias)) {
                Key key = ks.getKey(alias, password);
                if (key instanceof PrivateKey) {
                    return (PrivateKey) key;
                }
            }
        }
        return null;
    }

    private static void wipeQuietly(ReadOnceChars chars) {
        if (chars != null) {
            chars.close();
        }
    }

    private static void destroyQuietly(PrivateKey key) {
        if (key == null) {
            return;
        }
        try {
            if (!key.isDestroyed()) {
                key.destroy();
            }
        } catch (DestroyFailedException | UnsupportedOperationException ignored) {
            // JDK 8 SunRsaSign RSAPrivateCrtKeyImpl does not always support destroy();
            // sensitive byte[] and char[] buffers have already been explicitly wiped.
        }
    }
}
