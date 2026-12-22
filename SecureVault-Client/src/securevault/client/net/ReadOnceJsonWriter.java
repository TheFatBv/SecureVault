package securevault.client.net;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import securevault.common.net.M2mProtocol;
import securevault.common.security.ReadOnceChars;
import securevault.common.util.MiniJson;

/**
 * Serializes the Client inner JSON payload directly to UTF-8 {@code byte[]}
 * without creating {@link String} objects for {@link ReadOnceChars} or {@code char[]} secrets.
 */
public final class ReadOnceJsonWriter {

    private static final int INITIAL_BUFFER_BYTES = 512;
    private static final byte WIPE_BYTE = 0;
    private static final char WIPE_CHAR = '\0';
    private static final byte[] HEX_DIGITS = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII);

    private ReadOnceJsonWriter() {
    }

    public static byte[] serializeInnerPayload(
            String action,
            char[] tokenChars,
            long timestampMs,
            String nonce,
            Map<String, String> publicFields,
            Map<String, ReadOnceChars> secretFields) {
        WipeableByteArrayOutputStream out = new WipeableByteArrayOutputStream(INITIAL_BUFFER_BYTES);
        try {
            out.write('{');
            writeFieldName(out, M2mProtocol.FIELD_ACTION);
            writeEscapedString(out, action);

            out.write(',');
            writeFieldName(out, ClientProtocol.FIELD_TOKEN);
            if (tokenChars == null || tokenChars.length == 0) {
                writeAscii(out, "null");
            } else {
                writeEscapedChars(out, tokenChars);
            }

            out.write(',');
            writeFieldName(out, M2mProtocol.FIELD_TIMESTAMP_MS);
            writeAscii(out, Long.toString(timestampMs));

            out.write(',');
            writeFieldName(out, ClientProtocol.FIELD_NONCE);
            writeEscapedString(out, nonce);

            out.write(',');
            writeFieldName(out, M2mProtocol.FIELD_DATA);
            out.write('{');

            boolean firstDataField = true;
            if (publicFields != null) {
                for (Map.Entry<String, String> entry : publicFields.entrySet()) {
                    if (!firstDataField) {
                        out.write(',');
                    }
                    firstDataField = false;
                    writeFieldName(out, entry.getKey());
                    if (entry.getValue() == null) {
                        writeAscii(out, "null");
                    } else {
                        writeEscapedString(out, entry.getValue());
                    }
                }
            }

            if (secretFields != null) {
                for (Map.Entry<String, ReadOnceChars> entry : secretFields.entrySet()) {
                    if (!firstDataField) {
                        out.write(',');
                    }
                    firstDataField = false;
                    writeFieldName(out, entry.getKey());
                    ReadOnceChars container = entry.getValue();
                    if (container == null) {
                        writeAscii(out, "null");
                    } else {
                        char[] secret = container.consume();
                        try {
                            writeEscapedChars(out, secret);
                        } finally {
                            Arrays.fill(secret, WIPE_CHAR);
                        }
                    }
                }
            }

            out.write('}');
            out.write('}');
            return out.toByteArray();
        } finally {
            out.wipe();
        }
    }

    /**
     * Serializes an inner payload whose {@code data} section is a pre-serialized JSON object
     * (e.g. {@code ORDER_CREATE} with nested attachments array), while still keeping
     * {@code tokenChars} out of {@link String} heap objects.
     */
    public static byte[] serializeStructuredInnerPayload(
            String action,
            char[] tokenChars,
            long timestampMs,
            String nonce,
            String rawDataJson) {
        WipeableByteArrayOutputStream out = new WipeableByteArrayOutputStream(INITIAL_BUFFER_BYTES);
        try {
            out.write('{');
            writeFieldName(out, M2mProtocol.FIELD_ACTION);
            writeEscapedString(out, action);

            out.write(',');
            writeFieldName(out, ClientProtocol.FIELD_TOKEN);
            if (tokenChars == null || tokenChars.length == 0) {
                writeAscii(out, "null");
            } else {
                writeEscapedChars(out, tokenChars);
            }

            out.write(',');
            writeFieldName(out, M2mProtocol.FIELD_TIMESTAMP_MS);
            writeAscii(out, Long.toString(timestampMs));

            out.write(',');
            writeFieldName(out, ClientProtocol.FIELD_NONCE);
            writeEscapedString(out, nonce);

            out.write(',');
            writeFieldName(out, M2mProtocol.FIELD_DATA);
            byte[] dataUtf8 = (rawDataJson == null || rawDataJson.trim().isEmpty() ? "{}" : rawDataJson)
                    .getBytes(StandardCharsets.UTF_8);
            try {
                out.write(dataUtf8, 0, dataUtf8.length);
            } finally {
                Arrays.fill(dataUtf8, WIPE_BYTE);
            }

            out.write('}');
            return out.toByteArray();
        } finally {
            out.wipe();
        }
    }

    /**
     * Serializes an inner payload with structured non-secret {@code publicDataFields} and
     * wipeable {@link ReadOnceChars} {@code secretDataFields} without allocating {@link String}
     * objects for secrets or the session token.
     */
    public static byte[] serializeStructuredInnerPayloadWithSecrets(
            String action,
            char[] tokenChars,
            long timestampMs,
            String nonce,
            Map<String, Object> publicDataFields,
            Map<String, ReadOnceChars> secretDataFields) {
        WipeableByteArrayOutputStream out = new WipeableByteArrayOutputStream(INITIAL_BUFFER_BYTES);
        try {
            out.write('{');
            writeFieldName(out, M2mProtocol.FIELD_ACTION);
            writeEscapedString(out, action);

            out.write(',');
            writeFieldName(out, ClientProtocol.FIELD_TOKEN);
            if (tokenChars == null || tokenChars.length == 0) {
                writeAscii(out, "null");
            } else {
                writeEscapedChars(out, tokenChars);
            }

            out.write(',');
            writeFieldName(out, M2mProtocol.FIELD_TIMESTAMP_MS);
            writeAscii(out, Long.toString(timestampMs));

            out.write(',');
            writeFieldName(out, ClientProtocol.FIELD_NONCE);
            writeEscapedString(out, nonce);

            out.write(',');
            writeFieldName(out, M2mProtocol.FIELD_DATA);

            boolean hasPublic = publicDataFields != null && !publicDataFields.isEmpty();
            if (hasPublic) {
                byte[] publicUtf8 = MiniJson.toJson(publicDataFields).getBytes(StandardCharsets.UTF_8);
                try {
                    out.write(publicUtf8, 0, publicUtf8.length - 1);
                } finally {
                    Arrays.fill(publicUtf8, WIPE_BYTE);
                }
            } else {
                out.write('{');
            }

            boolean firstDataField = !hasPublic;
            if (secretDataFields != null) {
                if (hasPublic) {
                    for (String secretKey : secretDataFields.keySet()) {
                        if (publicDataFields.containsKey(secretKey)) {
                            throw new IllegalArgumentException(
                                    "Secret field must not appear in publicDataFields: " + secretKey);
                        }
                    }
                }
                for (Map.Entry<String, ReadOnceChars> entry : secretDataFields.entrySet()) {
                    if (!firstDataField) {
                        out.write(',');
                    }
                    firstDataField = false;
                    writeFieldName(out, entry.getKey());
                    ReadOnceChars container = entry.getValue();
                    if (container == null) {
                        writeAscii(out, "null");
                    } else {
                        char[] secret = container.consume();
                        try {
                            writeEscapedChars(out, secret);
                        } finally {
                            Arrays.fill(secret, WIPE_CHAR);
                        }
                    }
                }
            }

            out.write('}');
            out.write('}');
            return out.toByteArray();
        } finally {
            closeAllSecrets(secretDataFields);
            out.wipe();
        }
    }

    private static void closeAllSecrets(Map<String, ReadOnceChars> secretDataFields) {
        if (secretDataFields == null) {
            return;
        }
        for (ReadOnceChars container : secretDataFields.values()) {
            if (container != null) {
                container.close();
            }
        }
    }

    private static void writeFieldName(ByteArrayOutputStream out, String name) {
        writeEscapedString(out, name);
        out.write(':');
    }

    private static void writeAscii(ByteArrayOutputStream out, String ascii) {
        byte[] bytes = ascii.getBytes(StandardCharsets.US_ASCII);
        out.write(bytes, 0, bytes.length);
    }

    private static void writeEscapedString(ByteArrayOutputStream out, String value) {
        char[] chars = value.toCharArray();
        try {
            writeEscapedChars(out, chars);
        } finally {
            Arrays.fill(chars, WIPE_CHAR);
        }
    }

    private static void writeEscapedChars(ByteArrayOutputStream out, char[] chars) {
        out.write('"');
        char[] singleCharBuf = new char[1];
        char[] pairBuf = new char[2];
        try {
            for (int i = 0; i < chars.length; i++) {
                char c = chars[i];
                switch (c) {
                    case '"':
                        writeAscii(out, "\\\"");
                        break;
                    case '\\':
                        writeAscii(out, "\\\\");
                        break;
                    case '\b':
                        writeAscii(out, "\\b");
                        break;
                    case '\f':
                        writeAscii(out, "\\f");
                        break;
                    case '\n':
                        writeAscii(out, "\\n");
                        break;
                    case '\r':
                        writeAscii(out, "\\r");
                        break;
                    case '\t':
                        writeAscii(out, "\\t");
                        break;
                    default:
                        if (c < 0x20) {
                            writeAscii(out, "\\u00");
                            out.write(HEX_DIGITS[(c >> 4) & 0x0F]);
                            out.write(HEX_DIGITS[c & 0x0F]);
                        } else if (c < 0x80) {
                            out.write(c);
                        } else if (Character.isHighSurrogate(c)
                                && i + 1 < chars.length
                                && Character.isLowSurrogate(chars[i + 1])) {
                            pairBuf[0] = c;
                            pairBuf[1] = chars[++i];
                            encodeUtf8Chars(out, pairBuf);
                        } else {
                            singleCharBuf[0] = c;
                            encodeUtf8Chars(out, singleCharBuf);
                        }
                }
            }
        } finally {
            Arrays.fill(singleCharBuf, WIPE_CHAR);
            Arrays.fill(pairBuf, WIPE_CHAR);
        }
        out.write('"');
    }

    private static void encodeUtf8Chars(ByteArrayOutputStream out, char[] buf) {
        ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(buf));
        while (bb.hasRemaining()) {
            out.write(bb.get());
        }
        if (bb.hasArray()) {
            Arrays.fill(bb.array(), WIPE_BYTE);
        }
    }

    private static final class WipeableByteArrayOutputStream extends ByteArrayOutputStream {

        WipeableByteArrayOutputStream(int size) {
            super(size);
        }

        void wipe() {
            if (buf != null) {
                Arrays.fill(buf, WIPE_BYTE);
            }
            count = 0;
        }
    }
}
