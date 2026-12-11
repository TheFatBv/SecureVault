package securevault.common.net;

import java.util.LinkedHashMap;
import java.util.Map;
import securevault.common.util.MiniJson;

/**
 * Immutable DTO representing a supporting document attached to an order request.
 */
public final class OrderAttachmentDto {

    private final String filename;
    private final String mimeType;
    private final String contentBase64;
    private final String sha256;

    public OrderAttachmentDto(String filename, String mimeType, String contentBase64, String sha256) {
        this.filename = filename;
        this.mimeType = mimeType;
        this.contentBase64 = contentBase64;
        this.sha256 = sha256;
    }

    public String getFilename() {
        return filename;
    }

    public String getMimeType() {
        return mimeType;
    }

    public String getContentBase64() {
        return contentBase64;
    }

    public String getSha256() {
        return sha256;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put(OrderProtocol.FIELD_FILENAME, filename);
        map.put(OrderProtocol.FIELD_MIME_TYPE, mimeType);
        map.put(OrderProtocol.FIELD_CONTENT_B64, contentBase64);
        map.put(OrderProtocol.FIELD_SHA256, sha256);
        return map;
    }

    public static OrderAttachmentDto fromMap(Map<String, Object> map) {
        return new OrderAttachmentDto(
                MiniJson.requireString(map, OrderProtocol.FIELD_FILENAME),
                MiniJson.requireString(map, OrderProtocol.FIELD_MIME_TYPE),
                MiniJson.requireString(map, OrderProtocol.FIELD_CONTENT_B64),
                MiniJson.requireString(map, OrderProtocol.FIELD_SHA256)
        );
    }
}
