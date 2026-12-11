package securevault.common.security;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Read-Once container for text secrets (passwords, PINs, OTPs) in {@code char[]}.
 * Enforces single-read semantics and immediate memory wiping with {@code '\0'}.
 */
public final class ReadOnceChars implements AutoCloseable {

    private static final char WIPE_CHAR = '\0';
    private static final byte WIPE_BYTE = 0;
    private static final String ERR_NULL_SECRET = "Secret char array cannot be null.";
    private static final String ERR_ALREADY_CONSUMED = "Read-Once text secret has already been consumed or wiped.";

    private char[] data;
    private boolean consumed;

    public ReadOnceChars(char[] secret) {
        if (secret == null) {
            throw new IllegalArgumentException(ERR_NULL_SECRET);
        }
        this.data = Arrays.copyOf(secret, secret.length);
        this.consumed = false;
    }

    /**
     * Returns a copy of the char array and wipes the internal buffer.
     * The caller must wipe the returned array using {@link Arrays#fill(char[], char)}.
     */
    public synchronized char[] consume() {
        ensureAvailable();
        char[] copy = Arrays.copyOf(data, data.length);
        wipe();
        return copy;
    }

    /**
     * Encodes the secret to UTF-8 without creating {@link String} objects and wipes the internal buffer.
     * The caller must wipe the returned {@code byte[]} using {@link Arrays#fill(byte[], byte)}.
     */
    public synchronized byte[] consumeAsUtf8Bytes() {
        ensureAvailable();
        CharBuffer charBuffer = CharBuffer.wrap(data);
        ByteBuffer byteBuffer = StandardCharsets.UTF_8.encode(charBuffer);
        byte[] bytes = new byte[byteBuffer.remaining()];
        byteBuffer.get(bytes);
        if (byteBuffer.hasArray()) {
            Arrays.fill(byteBuffer.array(), WIPE_BYTE);
        }
        wipe();
        return bytes;
    }

    public synchronized boolean isConsumed() {
        return consumed;
    }

    public synchronized int length() {
        ensureAvailable();
        return data.length;
    }

    private void ensureAvailable() {
        if (consumed || data == null) {
            throw new IllegalStateException(ERR_ALREADY_CONSUMED);
        }
    }

    private void wipe() {
        if (data != null) {
            Arrays.fill(data, WIPE_CHAR);
            data = null;
        }
        consumed = true;
    }

    @Override
    public synchronized void close() {
        wipe();
    }
}
