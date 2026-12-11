package securevault.common.net;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Binary frame codec with a 4-byte big-endian int32 length prefix.
 * Enforces {@code 0 < length <= maxFrameBytes} before allocating memory to mitigate DoS attacks.
 */
public final class FrameCodec {

    private static final int BYTES_PER_KIB = 1024;
    private static final int BYTES_PER_MIB = BYTES_PER_KIB * BYTES_PER_KIB;
    private static final int CLIENT_MAX_MIB = 16;
    private static final int M2M_MAX_MIB = 24;

    public static final int DEFAULT_MAX_CLIENT_FRAME_BYTES = CLIENT_MAX_MIB * BYTES_PER_MIB;
    public static final int DEFAULT_MAX_M2M_FRAME_BYTES = M2M_MAX_MIB * BYTES_PER_MIB;

    private static final int MIN_FRAME_BYTES = 1;
    private static final String ERR_INVALID_INCOMING_SIZE = "Incoming frame size is invalid or exceeds limit.";
    private static final String ERR_INVALID_OUTGOING_PAYLOAD = "Outgoing payload is invalid or exceeds frame limit.";

    private FrameCodec() {
    }

    public static byte[] readFrame(InputStream in, int maxFrameBytes) throws IOException {
        DataInputStream dis = new DataInputStream(in);
        int length;
        try {
            length = dis.readInt();
        } catch (EOFException eof) {
            return null;
        }

        if (length < MIN_FRAME_BYTES || length > maxFrameBytes) {
            throw new IOException(ERR_INVALID_INCOMING_SIZE);
        }

        byte[] payload = new byte[length];
        dis.readFully(payload);
        return payload;
    }

    public static void writeFrame(OutputStream out, byte[] payload, int maxFrameBytes) throws IOException {
        if (payload == null || payload.length < MIN_FRAME_BYTES || payload.length > maxFrameBytes) {
            throw new IOException(ERR_INVALID_OUTGOING_PAYLOAD);
        }
        DataOutputStream dos = new DataOutputStream(out);
        dos.writeInt(payload.length);
        dos.write(payload);
        dos.flush();
    }
}
