package securevault.server.domain;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Immutable Domain Primitive for bounded authorizer decision comments.
 */
public final class DecisionComment {

    private static final int MAX_LEN = 300;
    private static final String EMPTY = "";
    private static final String CONTROL_CHARS_REGEX = "[\\x00-\\x1F\\x7F]";
    private static final Pattern CONTROL_CHARS = Pattern.compile(CONTROL_CHARS_REGEX);
    private static final String FORBIDDEN_LT = "<";
    private static final String FORBIDDEN_GT = ">";
    private static final String ERR_INVALID =
            "Invalid decision comment (max 300 characters, no control characters or '<'/'>').";

    private final String value;

    private DecisionComment(String value) {
        if (value.length() > MAX_LEN
                || CONTROL_CHARS.matcher(value).find()
                || value.contains(FORBIDDEN_LT)
                || value.contains(FORBIDDEN_GT)) {
            throw new DomainValidationException(ERR_INVALID);
        }
        this.value = value;
    }

    public static DecisionComment of(String raw) {
        return new DecisionComment(raw == null ? EMPTY : raw.trim());
    }

    public String value() {
        return value;
    }

    public boolean isEmpty() {
        return value.isEmpty();
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof DecisionComment) && value.equals(((DecisionComment) o).value);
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
