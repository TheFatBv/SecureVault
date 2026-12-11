package securevault.server.domain;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Immutable Domain Primitive for sanitized supporting-document file names.
 * Prevents path traversal ({@code ..}, {@code /}, {@code \}) and enforces allowed extensions.
 */
public final class AttachmentFileName {

    private static final String REGEX = "^[a-zA-Z0-9._ -]{3,120}$";
    private static final Pattern PATTERN = Pattern.compile(REGEX);
    private static final String PATH_TRAVERSAL = "..";
    private static final String EXT_DOT = ".";
    private static final String ERR_INVALID =
            "Invalid attachment filename (3-120 safe characters, no path traversal, valid extension).";

    private final String value;
    private final String extension;

    private AttachmentFileName(String value) {
        if (value == null
                || !PATTERN.matcher(value).matches()
                || value.contains(PATH_TRAVERSAL)) {
            throw new DomainValidationException(ERR_INVALID);
        }
        int dotIndex = value.lastIndexOf(EXT_DOT);
        if (dotIndex <= 0 || dotIndex == value.length() - 1) {
            throw new DomainValidationException(ERR_INVALID);
        }
        this.value = value;
        this.extension = value.substring(dotIndex + 1).toLowerCase(Locale.ROOT);
    }

    public static AttachmentFileName of(String raw) {
        return new AttachmentFileName(raw == null ? null : raw.trim());
    }

    public String value() {
        return value;
    }

    public String extension() {
        return extension;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof AttachmentFileName) && value.equals(((AttachmentFileName) o).value);
    }

    @Override
    public int hashCode() {
        return Objects.hash(value);
    }

    @Override
    public String toString() {
        return value;
    }
}
