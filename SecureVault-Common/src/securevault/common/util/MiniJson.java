package securevault.common.util;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal pure-JDK 8 JSON parser and serializer (no external dependencies).
 * Enforces a maximum nesting depth to mitigate recursion-based DoS attacks.
 */
public final class MiniJson {

    private static final int MAX_DEPTH = 16;
    private static final int INITIAL_DEPTH = 0;
    private static final int DEPTH_STEP = 1;
    private static final int INITIAL_POS = 0;
    private static final int CHAR_STEP = 1;
    private static final int HEX_RADIX = 16;
    private static final int UNICODE_HEX_LEN = 4;
    private static final int CONTROL_CHAR_LIMIT = 0x20;

    private static final char CHAR_OPEN_BRACE = '{';
    private static final char CHAR_CLOSE_BRACE = '}';
    private static final char CHAR_OPEN_BRACKET = '[';
    private static final char CHAR_CLOSE_BRACKET = ']';
    private static final char CHAR_COLON = ':';
    private static final char CHAR_COMMA = ',';
    private static final char CHAR_QUOTE = '"';
    private static final char CHAR_BACKSLASH = '\\';
    private static final char CHAR_SLASH = '/';
    private static final char CHAR_MINUS = '-';
    private static final char CHAR_PLUS = '+';
    private static final char CHAR_DOT = '.';
    private static final char CHAR_EXP_LOWER = 'e';
    private static final char CHAR_EXP_UPPER = 'E';
    private static final char CHAR_ZERO = '0';
    private static final char CHAR_NINE = '9';
    private static final char CHAR_TRUE_START = 't';
    private static final char CHAR_FALSE_START = 'f';
    private static final char CHAR_NULL_START = 'n';
    private static final char CHAR_SPACE = ' ';
    private static final char CHAR_TAB = '\t';
    private static final char CHAR_NEWLINE = '\n';
    private static final char CHAR_CR = '\r';
    private static final char CHAR_BACKSPACE = '\b';
    private static final char CHAR_FORMFEED = '\f';
    private static final char ESC_CODE_B = 'b';
    private static final char ESC_CODE_F = 'f';
    private static final char ESC_CODE_N = 'n';
    private static final char ESC_CODE_R = 'r';
    private static final char ESC_CODE_T = 't';
    private static final char ESC_CODE_U = 'u';

    private static final String LITERAL_TRUE = "true";
    private static final String LITERAL_FALSE = "false";
    private static final String LITERAL_NULL = "null";
    private static final String ESCAPED_QUOTE = "\\\"";
    private static final String ESCAPED_BACKSLASH = "\\\\";
    private static final String ESCAPED_BACKSPACE = "\\b";
    private static final String ESCAPED_FORMFEED = "\\f";
    private static final String ESCAPED_NEWLINE = "\\n";
    private static final String ESCAPED_CR = "\\r";
    private static final String ESCAPED_TAB = "\\t";
    private static final String UNICODE_ESCAPE_FORMAT = "\\u%04x";

    private static final String ERR_EMPTY_JSON = "JSON input is null or empty.";
    private static final String ERR_TRAILING_CONTENT = "Unexpected trailing content in JSON.";
    private static final String ERR_ROOT_NOT_OBJECT = "Expected a root JSON object.";
    private static final String ERR_MISSING_STRING_PREFIX = "Missing or blank required string field: ";
    private static final String ERR_MISSING_NUMBER_PREFIX = "Missing or invalid required numeric field: ";
    private static final String ERR_MAX_DEPTH = "Maximum JSON nesting depth exceeded.";
    private static final String ERR_UNEXPECTED_EOF = "Unexpected end of JSON input.";
    private static final String ERR_INVALID_CHAR_AT = "Invalid JSON character at position ";
    private static final String ERR_EXPECTED_KEY_AT = "Expected string key at position ";
    private static final String ERR_INCOMPLETE_ESCAPE = "Incomplete JSON escape sequence.";
    private static final String ERR_INCOMPLETE_UNICODE = "Incomplete \\u Unicode escape sequence.";
    private static final String ERR_INVALID_ESCAPE_PREFIX = "Invalid JSON escape sequence: \\";
    private static final String ERR_UNESCAPED_CONTROL = "Unescaped control character in JSON string.";
    private static final String ERR_UNCLOSED_STRING = "Unterminated JSON string.";
    private static final String ERR_INVALID_NUMBER_PREFIX = "Invalid JSON number: ";
    private static final String ERR_INVALID_LITERAL_AT = "Invalid JSON literal at position ";
    private static final String ERR_EXPECTED_CHAR_FMT = "Expected '%c' at position %d";

    private final String input;
    private int pos;

    private MiniJson(String input) {
        this.input = input;
        this.pos = INITIAL_POS;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String json) {
        if (json == null || json.trim().isEmpty()) {
            throw new IllegalArgumentException(ERR_EMPTY_JSON);
        }
        MiniJson parser = new MiniJson(json);
        Object value = parser.readValue(INITIAL_DEPTH);
        parser.skipWhitespace();
        if (parser.pos != parser.input.length()) {
            throw new IllegalArgumentException(ERR_TRAILING_CONTENT);
        }
        if (!(value instanceof Map)) {
            throw new IllegalArgumentException(ERR_ROOT_NOT_OBJECT);
        }
        return (Map<String, Object>) value;
    }

    public static String requireString(Map<String, Object> obj, String key) {
        Object val = obj.get(key);
        if (!(val instanceof String) || ((String) val).trim().isEmpty()) {
            throw new IllegalArgumentException(ERR_MISSING_STRING_PREFIX + key);
        }
        return (String) val;
    }

    public static long requireLong(Map<String, Object> obj, String key) {
        Object val = obj.get(key);
        if (!(val instanceof Number)) {
            throw new IllegalArgumentException(ERR_MISSING_NUMBER_PREFIX + key);
        }
        return ((Number) val).longValue();
    }

    public static String toJson(Map<String, ?> map) {
        StringBuilder sb = new StringBuilder();
        writeObject(sb, map);
        return sb.toString();
    }

    private static void writeValue(StringBuilder sb, Object value) {
        if (value == null) {
            sb.append(LITERAL_NULL);
        } else if (value instanceof String) {
            writeString(sb, (String) value);
        } else if (value instanceof Number || value instanceof Boolean) {
            sb.append(value.toString());
        } else if (value instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, ?> map = (Map<String, ?>) value;
            writeObject(sb, map);
        } else if (value instanceof List) {
            writeArray(sb, (List<?>) value);
        } else {
            writeString(sb, value.toString());
        }
    }

    private static void writeObject(StringBuilder sb, Map<String, ?> map) {
        sb.append(CHAR_OPEN_BRACE);
        boolean first = true;
        for (Map.Entry<String, ?> entry : map.entrySet()) {
            if (!first) {
                sb.append(CHAR_COMMA);
            }
            first = false;
            writeString(sb, entry.getKey());
            sb.append(CHAR_COLON);
            writeValue(sb, entry.getValue());
        }
        sb.append(CHAR_CLOSE_BRACE);
    }

    private static void writeArray(StringBuilder sb, List<?> list) {
        sb.append(CHAR_OPEN_BRACKET);
        boolean first = true;
        for (Object item : list) {
            if (!first) {
                sb.append(CHAR_COMMA);
            }
            first = false;
            writeValue(sb, item);
        }
        sb.append(CHAR_CLOSE_BRACKET);
    }

    private static void writeString(StringBuilder sb, String s) {
        sb.append(CHAR_QUOTE);
        for (int i = INITIAL_POS; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case CHAR_QUOTE:
                    sb.append(ESCAPED_QUOTE);
                    break;
                case CHAR_BACKSLASH:
                    sb.append(ESCAPED_BACKSLASH);
                    break;
                case CHAR_BACKSPACE:
                    sb.append(ESCAPED_BACKSPACE);
                    break;
                case CHAR_FORMFEED:
                    sb.append(ESCAPED_FORMFEED);
                    break;
                case CHAR_NEWLINE:
                    sb.append(ESCAPED_NEWLINE);
                    break;
                case CHAR_CR:
                    sb.append(ESCAPED_CR);
                    break;
                case CHAR_TAB:
                    sb.append(ESCAPED_TAB);
                    break;
                default:
                    if (c < CONTROL_CHAR_LIMIT) {
                        sb.append(String.format(UNICODE_ESCAPE_FORMAT, (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append(CHAR_QUOTE);
    }

    private Object readValue(int depth) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException(ERR_MAX_DEPTH);
        }
        skipWhitespace();
        if (pos >= input.length()) {
            throw new IllegalArgumentException(ERR_UNEXPECTED_EOF);
        }
        char c = input.charAt(pos);
        switch (c) {
            case CHAR_OPEN_BRACE:
                return readObject(depth + DEPTH_STEP);
            case CHAR_OPEN_BRACKET:
                return readArray(depth + DEPTH_STEP);
            case CHAR_QUOTE:
                return readString();
            case CHAR_TRUE_START:
                return readLiteral(LITERAL_TRUE, Boolean.TRUE);
            case CHAR_FALSE_START:
                return readLiteral(LITERAL_FALSE, Boolean.FALSE);
            case CHAR_NULL_START:
                return readLiteral(LITERAL_NULL, null);
            default:
                if (c == CHAR_MINUS || (c >= CHAR_ZERO && c <= CHAR_NINE)) {
                    return readNumber();
                }
                throw new IllegalArgumentException(ERR_INVALID_CHAR_AT + pos);
        }
    }

    private Map<String, Object> readObject(int depth) {
        expect(CHAR_OPEN_BRACE);
        Map<String, Object> map = new LinkedHashMap<>();
        skipWhitespace();
        if (peek(CHAR_CLOSE_BRACE)) {
            pos += CHAR_STEP;
            return map;
        }
        while (true) {
            skipWhitespace();
            if (!peek(CHAR_QUOTE)) {
                throw new IllegalArgumentException(ERR_EXPECTED_KEY_AT + pos);
            }
            String key = readString();
            skipWhitespace();
            expect(CHAR_COLON);
            Object val = readValue(depth);
            map.put(key, val);
            skipWhitespace();
            if (peek(CHAR_CLOSE_BRACE)) {
                pos += CHAR_STEP;
                return map;
            }
            expect(CHAR_COMMA);
        }
    }

    private List<Object> readArray(int depth) {
        expect(CHAR_OPEN_BRACKET);
        List<Object> list = new ArrayList<>();
        skipWhitespace();
        if (peek(CHAR_CLOSE_BRACKET)) {
            pos += CHAR_STEP;
            return list;
        }
        while (true) {
            list.add(readValue(depth));
            skipWhitespace();
            if (peek(CHAR_CLOSE_BRACKET)) {
                pos += CHAR_STEP;
                return list;
            }
            expect(CHAR_COMMA);
        }
    }

    private String readString() {
        expect(CHAR_QUOTE);
        StringBuilder sb = new StringBuilder();
        while (pos < input.length()) {
            char c = input.charAt(pos);
            pos += CHAR_STEP;
            if (c == CHAR_QUOTE) {
                return sb.toString();
            }
            if (c == CHAR_BACKSLASH) {
                if (pos >= input.length()) {
                    throw new IllegalArgumentException(ERR_INCOMPLETE_ESCAPE);
                }
                char esc = input.charAt(pos);
                pos += CHAR_STEP;
                switch (esc) {
                    case CHAR_QUOTE:
                        sb.append(CHAR_QUOTE);
                        break;
                    case CHAR_BACKSLASH:
                        sb.append(CHAR_BACKSLASH);
                        break;
                    case CHAR_SLASH:
                        sb.append(CHAR_SLASH);
                        break;
                    case ESC_CODE_B:
                        sb.append(CHAR_BACKSPACE);
                        break;
                    case ESC_CODE_F:
                        sb.append(CHAR_FORMFEED);
                        break;
                    case ESC_CODE_N:
                        sb.append(CHAR_NEWLINE);
                        break;
                    case ESC_CODE_R:
                        sb.append(CHAR_CR);
                        break;
                    case ESC_CODE_T:
                        sb.append(CHAR_TAB);
                        break;
                    case ESC_CODE_U:
                        if (pos + UNICODE_HEX_LEN > input.length()) {
                            throw new IllegalArgumentException(ERR_INCOMPLETE_UNICODE);
                        }
                        String hex = input.substring(pos, pos + UNICODE_HEX_LEN);
                        pos += UNICODE_HEX_LEN;
                        sb.append((char) Integer.parseInt(hex, HEX_RADIX));
                        break;
                    default:
                        throw new IllegalArgumentException(ERR_INVALID_ESCAPE_PREFIX + esc);
                }
            } else if (c < CONTROL_CHAR_LIMIT) {
                throw new IllegalArgumentException(ERR_UNESCAPED_CONTROL);
            } else {
                sb.append(c);
            }
        }
        throw new IllegalArgumentException(ERR_UNCLOSED_STRING);
    }

    private Number readNumber() {
        int start = pos;
        if (peek(CHAR_MINUS)) {
            pos += CHAR_STEP;
        }
        while (pos < input.length() && Character.isDigit(input.charAt(pos))) {
            pos += CHAR_STEP;
        }
        boolean isDecimal = false;
        if (pos < input.length() && input.charAt(pos) == CHAR_DOT) {
            isDecimal = true;
            pos += CHAR_STEP;
            while (pos < input.length() && Character.isDigit(input.charAt(pos))) {
                pos += CHAR_STEP;
            }
        }
        if (pos < input.length()
                && (input.charAt(pos) == CHAR_EXP_LOWER || input.charAt(pos) == CHAR_EXP_UPPER)) {
            isDecimal = true;
            pos += CHAR_STEP;
            if (pos < input.length()
                    && (input.charAt(pos) == CHAR_PLUS || input.charAt(pos) == CHAR_MINUS)) {
                pos += CHAR_STEP;
            }
            while (pos < input.length() && Character.isDigit(input.charAt(pos))) {
                pos += CHAR_STEP;
            }
        }
        String raw = input.substring(start, pos);
        try {
            return isDecimal ? Double.valueOf(raw) : Long.valueOf(raw);
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException(ERR_INVALID_NUMBER_PREFIX + raw, ex);
        }
    }

    private Object readLiteral(String expected, Object result) {
        if (!input.startsWith(expected, pos)) {
            throw new IllegalArgumentException(ERR_INVALID_LITERAL_AT + pos);
        }
        pos += expected.length();
        return result;
    }

    private void skipWhitespace() {
        while (pos < input.length()) {
            char c = input.charAt(pos);
            if (c == CHAR_SPACE || c == CHAR_TAB || c == CHAR_NEWLINE || c == CHAR_CR) {
                pos += CHAR_STEP;
            } else {
                break;
            }
        }
    }

    private boolean peek(char expected) {
        return pos < input.length() && input.charAt(pos) == expected;
    }

    private void expect(char expected) {
        if (pos >= input.length() || input.charAt(pos) != expected) {
            throw new IllegalArgumentException(String.format(ERR_EXPECTED_CHAR_FMT, expected, pos));
        }
        pos += CHAR_STEP;
    }
}
