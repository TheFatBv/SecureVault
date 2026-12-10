package securevault.common.security;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Contenedor Read-Once para secretos textuales (contraseñas, PIN, OTP) en {@code char[]}.
 * Garantiza lectura única y limpieza inmediata en memoria con {@code '\0'}.
 */
public final class ReadOnceChars implements AutoCloseable {

    private static final char WIPE_CHAR = '\0';
    private static final byte WIPE_BYTE = 0;
    private static final String ERR_NULL_SECRET = "El secreto no puede ser nulo.";
    private static final String ERR_ALREADY_CONSUMED = "El secreto Read-Once ya fue consumido o limpiado.";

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
     * Devuelve una copia del arreglo y limpia el buffer interno.
     * El llamador debe limpiar el arreglo devuelto con {@link Arrays#fill(char[], char)}.
     */
    public synchronized char[] consume() {
        ensureAvailable();
        char[] copy = Arrays.copyOf(data, data.length);
        wipe();
        return copy;
    }

    /**
     * Convierte el secreto a UTF-8 sin crear objetos {@link String} y limpia el buffer interno.
     * El llamador debe limpiar el {@code byte[]} devuelto con {@link Arrays#fill(byte[], byte)}.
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
