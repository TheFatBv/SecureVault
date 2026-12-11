package securevault.client.security;

import java.util.Arrays;
import securevault.common.security.ReadOnceChars;

/**
 * Fixed-capacity wipeable {@code char[]} buffer for PIN/OTP entry.
 * Avoids creating {@link String} objects while digits are entered or erased.
 */
public final class SecurePinBuffer {

    private static final char WIPE_CHAR = '\0';

    private final int minDigits;
    private final int maxDigits;
    private final char[] buffer;
    private int length;

    public SecurePinBuffer(int minDigits, int maxDigits) {
        if (minDigits < 1 || maxDigits < minDigits) {
            throw new IllegalArgumentException("Invalid PIN length bounds.");
        }
        this.minDigits = minDigits;
        this.maxDigits = maxDigits;
        this.buffer = new char[maxDigits];
        this.length = 0;
    }

    public boolean appendDigit(char digit) {
        if (digit < '0' || digit > '9' || length >= maxDigits) {
            return false;
        }
        buffer[length++] = digit;
        return true;
    }

    public boolean backspace() {
        if (length <= 0) {
            return false;
        }
        buffer[--length] = WIPE_CHAR;
        return true;
    }

    public void clear() {
        Arrays.fill(buffer, WIPE_CHAR);
        length = 0;
    }

    public boolean isReady() {
        return length >= minDigits && length <= maxDigits;
    }

    public int getLength() {
        return length;
    }

    public int getMinDigits() {
        return minDigits;
    }

    public int getMaxDigits() {
        return maxDigits;
    }

    public ReadOnceChars consumeAsReadOnceChars() {
        char[] snapshot = Arrays.copyOf(buffer, length);
        try {
            clear();
            return new ReadOnceChars(snapshot);
        } finally {
            Arrays.fill(snapshot, WIPE_CHAR);
        }
    }
}
