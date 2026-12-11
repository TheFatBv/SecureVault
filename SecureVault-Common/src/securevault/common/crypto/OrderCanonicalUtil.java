package securevault.common.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;

/**
 * Deterministic SHA-256 hashing and canonical signing payload builders for financial orders
 * and authorizer decisions (shared by Client and Core for Non-Repudiation).
 */
public final class OrderCanonicalUtil {

    private static final String SHA256_ALGORITHM = "SHA-256";
    private static final String FIELD_SEPARATOR = "|";
    private static final String HASH_LIST_SEPARATOR = ",";
    private static final String EMPTY_STRING = "";
    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();
    private static final int HIGH_NIBBLE_SHIFT = 4;
    private static final int NIBBLE_MASK = 0x0F;
    private static final int BYTE_MASK = 0xFF;

    private static final String ERR_NULL_DATA = "Data for SHA-256 hashing cannot be null.";
    private static final String ERR_SHA256_UNAVAILABLE = "SHA-256 algorithm is unavailable.";
    private static final String ERR_NULL_HASH_LIST = "Attachment SHA-256 list cannot be null or empty.";

    private OrderCanonicalUtil() {
    }

    public static String sha256Hex(byte[] data) throws CryptoException {
        if (data == null) {
            throw new IllegalArgumentException(ERR_NULL_DATA);
        }
        try {
            MessageDigest md = MessageDigest.getInstance(SHA256_ALGORITHM);
            byte[] digest = md.digest(data);
            return toLowerHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new CryptoException(ERR_SHA256_UNAVAILABLE, ex);
        }
    }

    public static String sha256Hex(String text) throws CryptoException {
        if (text == null) {
            throw new IllegalArgumentException(ERR_NULL_DATA);
        }
        return sha256Hex(text.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Canonical payload signed by the Operator ({@code ORDER_CREATE}):
     * {@code folio|canonicalAmount|beneficiary|description|requestNonce|requestTimestampMs|sha1,sha2,...}
     */
    public static String buildOrderCreateCanonical(
            String folio,
            String canonicalAmount,
            String beneficiary,
            String description,
            String requestNonce,
            long requestTimestampMs,
            List<String> fileSha256List) {
        if (fileSha256List == null || fileSha256List.isEmpty()) {
            throw new IllegalArgumentException(ERR_NULL_HASH_LIST);
        }
        StringBuilder filesJoined = new StringBuilder();
        for (int i = 0; i < fileSha256List.size(); i++) {
            if (i > 0) {
                filesJoined.append(HASH_LIST_SEPARATOR);
            }
            filesJoined.append(fileSha256List.get(i).toLowerCase());
        }
        return safe(folio)
                + FIELD_SEPARATOR + safe(canonicalAmount)
                + FIELD_SEPARATOR + safe(beneficiary)
                + FIELD_SEPARATOR + safe(description)
                + FIELD_SEPARATOR + safe(requestNonce)
                + FIELD_SEPARATOR + requestTimestampMs
                + FIELD_SEPARATOR + filesJoined.toString();
    }

    /**
     * Canonical payload signed by the Authorizer ({@code ORDER_DECIDE}):
     * {@code orderId|folio|canonicalOrderHash|decision|comment|decisionNonce|decisionTimestampMs}
     */
    public static String buildOrderDecisionCanonical(
            long orderId,
            String folio,
            String canonicalOrderHash,
            String decision,
            String comment,
            String decisionNonce,
            long decisionTimestampMs) {
        return orderId
                + FIELD_SEPARATOR + safe(folio)
                + FIELD_SEPARATOR + safe(canonicalOrderHash).toLowerCase()
                + FIELD_SEPARATOR + safe(decision)
                + FIELD_SEPARATOR + safe(comment)
                + FIELD_SEPARATOR + safe(decisionNonce)
                + FIELD_SEPARATOR + decisionTimestampMs;
    }

    public static String toLowerHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & BYTE_MASK;
            out[i * 2] = HEX_DIGITS[v >>> HIGH_NIBBLE_SHIFT];
            out[i * 2 + 1] = HEX_DIGITS[v & NIBBLE_MASK];
        }
        return new String(out);
    }

    private static String safe(String s) {
        return s == null ? EMPTY_STRING : s;
    }
}
