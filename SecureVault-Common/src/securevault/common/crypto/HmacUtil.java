package securevault.common.crypto;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Utilidad sin estado para cálculo y verificación en tiempo constante de {@code HmacSHA256}.
 */
public final class HmacUtil {

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final int MIN_KEY_BYTES = 32;

    private static final String ERR_INVALID_KEY = "La llave HMAC debe tener al menos 32 bytes.";
    private static final String ERR_NULL_DATA = "Los datos para HMAC no pueden ser nulos.";
    private static final String ERR_HMAC_COMPUTE = "Error al calcular HmacSHA256.";

    private HmacUtil() {
    }

    public static byte[] sign(byte[] key, byte[] data) throws CryptoException {
        if (key == null || key.length < MIN_KEY_BYTES) {
            throw new IllegalArgumentException(ERR_INVALID_KEY);
        }
        if (data == null) {
            throw new IllegalArgumentException(ERR_NULL_DATA);
        }
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));
            return mac.doFinal(data);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(ERR_HMAC_COMPUTE, ex);
        }
    }

    /**
     * Verifica una firma HMAC en tiempo constante mediante {@link MessageDigest#isEqual}.
     */
    public static boolean verify(byte[] key, byte[] data, byte[] expectedMac) throws CryptoException {
        if (expectedMac == null) {
            return false;
        }
        byte[] computed = sign(key, data);
        return MessageDigest.isEqual(computed, expectedMac);
    }
}
