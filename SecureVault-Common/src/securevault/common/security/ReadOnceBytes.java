package securevault.common.security;

import java.util.Arrays;

/**
 * Contenedor Read-Once para secretos binarios (llaves AES, llaves privadas, PSK) en {@code byte[]}.
 * Garantiza lectura única y limpieza inmediata en memoria con {@code (byte) 0}.
 */
public final class ReadOnceBytes implements AutoCloseable {

    private static final byte WIPE_BYTE = 0;
    private static final String ERR_NULL_SECRET = "El arreglo secreto no puede ser nulo.";
    private static final String ERR_ALREADY_CONSUMED = "El secreto binario Read-Once ya fue consumido o limpiado.";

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
     * Devuelve una copia del arreglo binario y limpia el buffer interno.
     * El llamador debe limpiar el arreglo devuelto con {@link Arrays#fill(byte[], byte)}.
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
