package securevault.common.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/**
 * Utilidad sin estado para cifrado híbrido {@code RSA-2048 OAEP-SHA256}
 * y firma digital {@code SHA256withRSA} (No Repudio).
 */
public final class RsaCryptoUtil {

    public static final int RSA_KEY_BITS = 2048;

    private static final String RSA_ALGORITHM = "RSA";
    private static final String RSA_OAEP_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String OAEP_HASH_ALG = "SHA-256";
    private static final String OAEP_MGF_ALG = "MGF1";
    private static final String SIGNATURE_ALGORITHM = "SHA256withRSA";

    private static final String ERR_NULL_PARAM = "Los parámetros criptográficos RSA no pueden ser nulos.";
    private static final String ERR_KEYPAIR_GEN = "Error al generar par de llaves RSA-2048.";
    private static final String ERR_RSA_ENCRYPT = "Error al cifrar con RSA-OAEP.";
    private static final String ERR_RSA_DECRYPT = "Error al descifrar con RSA-OAEP.";
    private static final String ERR_SIGN = "Error al firmar datos con SHA256withRSA.";
    private static final String ERR_VERIFY = "Error al verificar firma SHA256withRSA.";
    private static final String ERR_KEY_DECODE = "Error al decodificar llave RSA.";

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final OAEPParameterSpec OAEP_SHA256_SPEC = new OAEPParameterSpec(
            OAEP_HASH_ALG,
            OAEP_MGF_ALG,
            MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT
    );

    private RsaCryptoUtil() {
    }

    public static KeyPair generateKeyPair() throws CryptoException {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(RSA_ALGORITHM);
            kpg.initialize(RSA_KEY_BITS, SECURE_RANDOM);
            return kpg.generateKeyPair();
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_KEYPAIR_GEN, ex);
        }
    }

    public static byte[] encryptOaep(PublicKey publicKey, byte[] data) throws CryptoException {
        if (publicKey == null || data == null) {
            throw new IllegalArgumentException(ERR_NULL_PARAM);
        }
        try {
            Cipher cipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, publicKey, OAEP_SHA256_SPEC, SECURE_RANDOM);
            return cipher.doFinal(data);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_RSA_ENCRYPT, ex);
        }
    }

    public static byte[] decryptOaep(PrivateKey privateKey, byte[] ciphertext) throws CryptoException {
        if (privateKey == null || ciphertext == null) {
            throw new IllegalArgumentException(ERR_NULL_PARAM);
        }
        try {
            Cipher cipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, privateKey, OAEP_SHA256_SPEC);
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_RSA_DECRYPT, ex);
        }
    }

    public static byte[] signSha256WithRsa(PrivateKey privateKey, byte[] data) throws CryptoException {
        if (privateKey == null || data == null) {
            throw new IllegalArgumentException(ERR_NULL_PARAM);
        }
        try {
            Signature sig = Signature.getInstance(SIGNATURE_ALGORITHM);
            sig.initSign(privateKey, SECURE_RANDOM);
            sig.update(data);
            return sig.sign();
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_SIGN, ex);
        }
    }

    public static boolean verifySha256WithRsa(PublicKey publicKey, byte[] data, byte[] signatureBytes)
            throws CryptoException {
        if (publicKey == null || data == null || signatureBytes == null) {
            return false;
        }
        try {
            Signature sig = Signature.getInstance(SIGNATURE_ALGORITHM);
            sig.initVerify(publicKey);
            sig.update(data);
            return sig.verify(signatureBytes);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_VERIFY, ex);
        }
    }

    public static PublicKey decodePublicKeyX509(byte[] encoded) throws CryptoException {
        if (encoded == null) {
            throw new IllegalArgumentException(ERR_NULL_PARAM);
        }
        try {
            return KeyFactory.getInstance(RSA_ALGORITHM).generatePublic(new X509EncodedKeySpec(encoded));
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_KEY_DECODE, ex);
        }
    }

    public static PrivateKey decodePrivateKeyPkcs8(byte[] encoded) throws CryptoException {
        if (encoded == null) {
            throw new IllegalArgumentException(ERR_NULL_PARAM);
        }
        try {
            return KeyFactory.getInstance(RSA_ALGORITHM).generatePrivate(new PKCS8EncodedKeySpec(encoded));
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_KEY_DECODE, ex);
        }
    }
}
