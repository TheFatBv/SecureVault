package securevault.common.net;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import securevault.common.util.MiniJson;

/**
 * Immutable DTO for the {@code data} section of an {@code ORDER_CREATE} payload.
 */
public final class OrderCreateRequest {

    private static final String ERR_FILES_REQUIRED = "Missing or invalid required array field: files";
    private static final String ERR_INVALID_FILE_ITEM = "Each element in 'files' must be a JSON object.";

    private final String folio;
    private final String amount;
    private final String beneficiary;
    private final String description;
    private final List<OrderAttachmentDto> files;
    private final String canonicalOrderHash;
    private final String requesterSignature;

    public OrderCreateRequest(
            String folio,
            String amount,
            String beneficiary,
            String description,
            List<OrderAttachmentDto> files,
            String canonicalOrderHash,
            String requesterSignature) {
        this.folio = folio;
        this.amount = amount;
        this.beneficiary = beneficiary;
        this.description = description;
        this.files = files == null
                ? Collections.<OrderAttachmentDto>emptyList()
                : Collections.unmodifiableList(new ArrayList<>(files));
        this.canonicalOrderHash = canonicalOrderHash;
        this.requesterSignature = requesterSignature;
    }

    public String getFolio() {
        return folio;
    }

    public String getAmount() {
        return amount;
    }

    public String getBeneficiary() {
        return beneficiary;
    }

    public String getDescription() {
        return description;
    }

    public List<OrderAttachmentDto> getFiles() {
        return files;
    }

    public String getCanonicalOrderHash() {
        return canonicalOrderHash;
    }

    public String getRequesterSignature() {
        return requesterSignature;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put(OrderProtocol.FIELD_FOLIO, folio);
        map.put(OrderProtocol.FIELD_AMOUNT, amount);
        map.put(OrderProtocol.FIELD_BENEFICIARY, beneficiary);
        map.put(OrderProtocol.FIELD_DESCRIPTION, description);
        List<Map<String, Object>> fileMaps = new ArrayList<>(files.size());
        for (OrderAttachmentDto file : files) {
            fileMaps.add(file.toMap());
        }
        map.put(OrderProtocol.FIELD_FILES, fileMaps);
        map.put(OrderProtocol.FIELD_CANONICAL_HASH, canonicalOrderHash);
        map.put(OrderProtocol.FIELD_REQUESTER_SIGNATURE, requesterSignature);
        return map;
    }

    public String toJson() {
        return MiniJson.toJson(toMap());
    }

    @SuppressWarnings("unchecked")
    public static OrderCreateRequest fromMap(Map<String, Object> obj) {
        Object rawFiles = obj.get(OrderProtocol.FIELD_FILES);
        if (!(rawFiles instanceof List)) {
            throw new IllegalArgumentException(ERR_FILES_REQUIRED);
        }
        List<?> rawList = (List<?>) rawFiles;
        List<OrderAttachmentDto> parsedFiles = new ArrayList<>(rawList.size());
        for (Object item : rawList) {
            if (!(item instanceof Map)) {
                throw new IllegalArgumentException(ERR_INVALID_FILE_ITEM);
            }
            parsedFiles.add(OrderAttachmentDto.fromMap((Map<String, Object>) item));
        }

        Object rawAmount = obj.get(OrderProtocol.FIELD_AMOUNT);
        String amountStr;
        if (rawAmount instanceof String) {
            amountStr = (String) rawAmount;
        } else if (rawAmount instanceof Number) {
            amountStr = rawAmount.toString();
        } else {
            amountStr = MiniJson.requireString(obj, OrderProtocol.FIELD_AMOUNT);
        }

        return new OrderCreateRequest(
                MiniJson.requireString(obj, OrderProtocol.FIELD_FOLIO),
                amountStr,
                MiniJson.requireString(obj, OrderProtocol.FIELD_BENEFICIARY),
                MiniJson.requireString(obj, OrderProtocol.FIELD_DESCRIPTION),
                parsedFiles,
                MiniJson.requireString(obj, OrderProtocol.FIELD_CANONICAL_HASH),
                MiniJson.requireString(obj, OrderProtocol.FIELD_REQUESTER_SIGNATURE)
        );
    }

    public static OrderCreateRequest fromJson(String json) {
        return fromMap(MiniJson.parseObject(json));
    }
}
