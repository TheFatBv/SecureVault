package securevault.common.security;

import java.util.Arrays;

/**
 * Read-Once container for binary secrets (AES keys, private keys, PSKs) in {@code byte[]}.
 * Enforces single-read semantics and immediate memory wiping with {@code (byte) 0}.
 */
public final class ReadOnceBytes implements AutoCloseable {

    private static final byte WIPE_BYTE = 0;
    private static final String ERR_NULL_SECRET = "Secret byte array cannot be null.";
    private static final String ERR_ALREADY_CONSUMED = "Read-Once binary secret has already been consumed or wiped.";

    private byte[] data;
    private boolean consumed;

    public ReadOnceBytes(byte[] secret) {
        if (secret == null) {
            throw new IllegalArgumentException(ERR_NULL_SECRET);
        }
        this.data = Arrays.copyOf(secret, secret.length);
        this.consumed = false;
    }

    /**
     * Returns a copy of the binary secret and wipes the internal buffer.
     * The caller must wipe the returned array using {@link Arrays#fill(byte[], byte)}.
     */
    public synchronized byte[] consume() {
        ensureAvailable();
        byte[] copy = Arrays.copyOf(data, data.length);
        wipe();
        return copy;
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
            Arrays.fill(data, WIPE_BYTE);
            data = null;
        }
        consumed = true;
    }

    @Override
    public synchronized void close() {
        wipe();
    }
}
