package securevault.server.domain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.OrderCanonicalUtil;
import securevault.common.net.OrderAttachmentDto;
import securevault.common.net.OrderProtocol;

/**
 * Validated supporting document whose size, MIME type, Magic Bytes, and SHA-256 digest
 * have been strictly verified against the server allowlist.
 */
public final class ValidatedAttachment implements AutoCloseable {

    private static final int MIN_SIZE_BYTES = 1;
    private static final int HEX_CHARS_PER_BYTE = 2;
    private static final int HEX_RADIX = 16;

    private static final String EXT_JPEG = "jpeg";
    private static final String EXT_JPG = "jpg";

    private static final String ERR_NULL_ATTACHMENT = "Attachment item cannot be null.";
    private static final String ERR_INVALID_BASE64 = "Attachment content is not valid Base64.";
    private static final String ERR_INVALID_SIZE =
            "Attachment size must be between 1 byte and 10 MiB.";
    private static final String ERR_UNSUPPORTED_MIME = "Attachment MIME type is not in the allowlist.";
    private static final String ERR_EXTENSION_MISMATCH =
            "Attachment file extension does not match its declared MIME type.";
    private static final String ERR_MAGIC_BYTES =
            "Attachment binary header (Magic Bytes) does not match its declared file type.";
    private static final String ERR_SHA256_MISMATCH =
            "Attachment SHA-256 digest does not match decoded content.";
    private static final String ERR_HASH_CALC = "Failed to compute attachment SHA-256 digest.";

    private final AttachmentFileName fileName;
    private final int fileTypeId;
    private final String mimeType;
    private final int sizeBytes;
    private final String sha256Hex;
    private byte[] rawBytes;

    private ValidatedAttachment(
            AttachmentFileName fileName,
            int fileTypeId,
            String mimeType,
            int sizeBytes,
            String sha256Hex,
            byte[] rawBytes) {
        this.fileName = fileName;
        this.fileTypeId = fileTypeId;
        this.mimeType = mimeType;
        this.sizeBytes = sizeBytes;
        this.sha256Hex = sha256Hex;
        this.rawBytes = rawBytes;
    }

    public static ValidatedAttachment validate(
            OrderAttachmentDto dto,
            List<AllowedFileType> allowlist) {
        if (dto == null) {
            throw new DomainValidationException(ERR_NULL_ATTACHMENT);
        }
        AttachmentFileName fileName = AttachmentFileName.of(dto.getFilename());
        String declaredMime = dto.getMimeType().trim().toLowerCase(Locale.ROOT);

        AllowedFileType matchedType = findByMime(allowlist, declaredMime);
        if (matchedType == null) {
            throw new DomainValidationException(ERR_UNSUPPORTED_MIME);
        }
        if (!extensionMatches(fileName.extension(), matchedType.getExtension())) {
            throw new DomainValidationException(ERR_EXTENSION_MISMATCH);
        }

        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(dto.getContentBase64());
        } catch (IllegalArgumentException ex) {
            throw new DomainValidationException(ERR_INVALID_BASE64);
        }

        if (decoded.length < MIN_SIZE_BYTES || decoded.length > OrderProtocol.MAX_ATTACHMENT_BYTES) {
            AesGcmUtil.wipe(decoded);
            throw new DomainValidationException(ERR_INVALID_SIZE);
        }

        if (!matchesMagicBytes(decoded, matchedType.getMagicBytesHex())) {
            AesGcmUtil.wipe(decoded);
            throw new DomainValidationException(ERR_MAGIC_BYTES);
        }

        String actualSha256;
        try {
            actualSha256 = OrderCanonicalUtil.sha256Hex(decoded);
        } catch (CryptoException ex) {
            AesGcmUtil.wipe(decoded);
            throw new DomainValidationException(ERR_HASH_CALC);
        }

        String declaredSha256 = dto.getSha256().trim().toLowerCase(Locale.ROOT);
        if (!MessageDigest.isEqual(
                actualSha256.getBytes(StandardCharsets.UTF_8),
                declaredSha256.getBytes(StandardCharsets.UTF_8))) {
            AesGcmUtil.wipe(decoded);
            throw new DomainValidationException(ERR_SHA256_MISMATCH);
        }

        return new ValidatedAttachment(
                fileName,
                matchedType.getFileTypeId(),
                matchedType.getMimeType(),
                decoded.length,
                actualSha256,
                decoded
        );
    }

    public AttachmentFileName getFileName() {
        return fileName;
    }

    public int getFileTypeId() {
        return fileTypeId;
    }

    public String getMimeType() {
        return mimeType;
    }

    public int getSizeBytes() {
        return sizeBytes;
    }

    public String getSha256Hex() {
        return sha256Hex;
    }

    public byte[] getRawBytes() {
        return rawBytes;
    }

    @Override
    public void close() {
        if (rawBytes != null) {
            AesGcmUtil.wipe(rawBytes);
            rawBytes = null;
        }
    }

    private static AllowedFileType findByMime(List<AllowedFileType> allowlist, String mime) {
        if (allowlist == null) {
            return null;
        }
        for (AllowedFileType type : allowlist) {
            if (type.getMimeType().equalsIgnoreCase(mime)) {
                return type;
            }
        }
        return null;
    }

    private static boolean extensionMatches(String actualExt, String allowedExt) {
        if (actualExt.equalsIgnoreCase(allowedExt)) {
            return true;
        }
        return EXT_JPG.equalsIgnoreCase(allowedExt) && EXT_JPEG.equalsIgnoreCase(actualExt);
    }

    private static boolean matchesMagicBytes(byte[] data, String magicHex) {
        byte[] expected = decodeHex(magicHex);
        if (data.length < expected.length) {
            return false;
        }
        byte[] prefix = Arrays.copyOf(data, expected.length);
        return MessageDigest.isEqual(prefix, expected);
    }

    private static byte[] decodeHex(String hex) {
        String clean = hex.trim();
        int len = clean.length();
        byte[] out = new byte[len / HEX_CHARS_PER_BYTE];
        for (int i = 0; i < len; i += HEX_CHARS_PER_BYTE) {
            out[i / HEX_CHARS_PER_BYTE] = (byte) Integer.parseInt(
                    clean.substring(i, i + HEX_CHARS_PER_BYTE), HEX_RADIX
            );
        }
        return out;
    }

    /**
     * Immutable entry mirroring a row in the {@code file_types} allowlist table.
     */
    public static final class AllowedFileType {

        private final int fileTypeId;
        private final String mimeType;
        private final String extension;
        private final String magicBytesHex;

        public AllowedFileType(int fileTypeId, String mimeType, String extension, String magicBytesHex) {
            this.fileTypeId = fileTypeId;
            this.mimeType = mimeType;
            this.extension = extension;
            this.magicBytesHex = magicBytesHex;
        }

        public int getFileTypeId() {
            return fileTypeId;
        }

        public String getMimeType() {
            return mimeType;
        }

        public String getExtension() {
            return extension;
        }

        public String getMagicBytesHex() {
            return magicBytesHex;
        }
    }
}
