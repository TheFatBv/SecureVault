package securevault.server.db;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import securevault.server.domain.ValidatedAttachment.AllowedFileType;

/**
 * Persistence contract for encrypted financial orders, supporting files, and immutable decisions.
 */
public interface OrderStore {

    List<AllowedFileType> loadAllowedFileTypes() throws OrderPersistenceException;

    long insertOrderWithFiles(NewOrderRecord order, List<NewOrderFileRecord> files)
            throws OrderPersistenceException;

    List<StoredOrder> findPendingOrders(int limit, int offset) throws OrderPersistenceException;

    Optional<StoredOrder> findOrderById(long orderId) throws OrderPersistenceException;

    void recordDecisionAndUpdateStatus(NewOrderDecisionRecord decision)
            throws OrderPersistenceException;

    /**
     * Persistence exception carrying an optional standard protocol error code
     * (e.g. SoD violation from DB trigger or duplicate folio/nonce).
     */
    final class OrderPersistenceException extends Exception {

        private static final long serialVersionUID = 1L;

        private final String protocolCode;

        public OrderPersistenceException(String protocolCode, String message) {
            super(message);
            this.protocolCode = protocolCode;
        }

        public OrderPersistenceException(String protocolCode, String message, Throwable cause) {
            super(message, cause);
            this.protocolCode = protocolCode;
        }

        public String getProtocolCode() {
            return protocolCode;
        }
    }

    final class NewOrderRecord {

        private final String folio;
        private final int requesterId;
        private final byte[] encryptedAmount;
        private final byte[] encryptedBeneficiary;
        private final byte[] encryptedDescription;
        private final String requestNonce;
        private final long requestTimestampMs;
        private final String canonicalOrderHash;
        private final String requesterSignature;

        public NewOrderRecord(
                String folio,
                int requesterId,
                byte[] encryptedAmount,
                byte[] encryptedBeneficiary,
                byte[] encryptedDescription,
                String requestNonce,
                long requestTimestampMs,
                String canonicalOrderHash,
                String requesterSignature) {
            this.folio = folio;
            this.requesterId = requesterId;
            this.encryptedAmount = encryptedAmount;
            this.encryptedBeneficiary = encryptedBeneficiary;
            this.encryptedDescription = encryptedDescription;
            this.requestNonce = requestNonce;
            this.requestTimestampMs = requestTimestampMs;
            this.canonicalOrderHash = canonicalOrderHash;
            this.requesterSignature = requesterSignature;
        }

        public String getFolio() {
            return folio;
        }

        public int getRequesterId() {
            return requesterId;
        }

        public byte[] getEncryptedAmount() {
            return encryptedAmount;
        }

        public byte[] getEncryptedBeneficiary() {
            return encryptedBeneficiary;
        }

        public byte[] getEncryptedDescription() {
            return encryptedDescription;
        }

        public String getRequestNonce() {
            return requestNonce;
        }

        public long getRequestTimestampMs() {
            return requestTimestampMs;
        }

        public String getCanonicalOrderHash() {
            return canonicalOrderHash;
        }

        public String getRequesterSignature() {
            return requesterSignature;
        }
    }

    final class NewOrderFileRecord {

        private final int fileIndex;
        private final int fileTypeId;
        private final String mimeType;
        private final byte[] encryptedFilename;
        private final int sizeBytes;
        private final String sha256Hash;
        private final byte[] encryptedContent;

        public NewOrderFileRecord(
                int fileIndex,
                int fileTypeId,
                String mimeType,
                byte[] encryptedFilename,
                int sizeBytes,
                String sha256Hash,
                byte[] encryptedContent) {
            this.fileIndex = fileIndex;
            this.fileTypeId = fileTypeId;
            this.mimeType = mimeType;
            this.encryptedFilename = encryptedFilename;
            this.sizeBytes = sizeBytes;
            this.sha256Hash = sha256Hash;
            this.encryptedContent = encryptedContent;
        }

        public int getFileIndex() {
            return fileIndex;
        }

        public int getFileTypeId() {
            return fileTypeId;
        }

        public String getMimeType() {
            return mimeType;
        }

        public byte[] getEncryptedFilename() {
            return encryptedFilename;
        }

        public int getSizeBytes() {
            return sizeBytes;
        }

        public String getSha256Hash() {
            return sha256Hash;
        }

        public byte[] getEncryptedContent() {
            return encryptedContent;
        }
    }

    final class NewOrderDecisionRecord {

        private final long orderId;
        private final int authorizerId;
        private final String targetOrderStatusCode;
        private final byte[] encryptedComment;
        private final String decisionNonce;
        private final long decisionTimestampMs;
        private final String authorizerSignature;

        public NewOrderDecisionRecord(
                long orderId,
                int authorizerId,
                String targetOrderStatusCode,
                byte[] encryptedComment,
                String decisionNonce,
                long decisionTimestampMs,
                String authorizerSignature) {
            this.orderId = orderId;
            this.authorizerId = authorizerId;
            this.targetOrderStatusCode = targetOrderStatusCode;
            this.encryptedComment = encryptedComment;
            this.decisionNonce = decisionNonce;
            this.decisionTimestampMs = decisionTimestampMs;
            this.authorizerSignature = authorizerSignature;
        }

        public long getOrderId() {
            return orderId;
        }

        public int getAuthorizerId() {
            return authorizerId;
        }

        public String getTargetOrderStatusCode() {
            return targetOrderStatusCode;
        }

        public byte[] getEncryptedComment() {
            return encryptedComment;
        }

        public String getDecisionNonce() {
            return decisionNonce;
        }

        public long getDecisionTimestampMs() {
            return decisionTimestampMs;
        }

        public String getAuthorizerSignature() {
            return authorizerSignature;
        }
    }

    final class StoredOrderFile {

        private final long fileId;
        private final int fileIndex;
        private final int fileTypeId;
        private final String mimeType;
        private final byte[] encryptedFilename;
        private final int sizeBytes;
        private final String sha256Hash;
        private final byte[] encryptedContent;

        public StoredOrderFile(
                long fileId,
                int fileIndex,
                int fileTypeId,
                String mimeType,
                byte[] encryptedFilename,
                int sizeBytes,
                String sha256Hash,
                byte[] encryptedContent) {
            this.fileId = fileId;
            this.fileIndex = fileIndex;
            this.fileTypeId = fileTypeId;
            this.mimeType = mimeType;
            this.encryptedFilename = encryptedFilename;
            this.sizeBytes = sizeBytes;
            this.sha256Hash = sha256Hash;
            this.encryptedContent = encryptedContent;
        }

        public long getFileId() {
            return fileId;
        }

        public int getFileIndex() {
            return fileIndex;
        }

        public int getFileTypeId() {
            return fileTypeId;
        }

        public String getMimeType() {
            return mimeType;
        }

        public byte[] getEncryptedFilename() {
            return encryptedFilename;
        }

        public int getSizeBytes() {
            return sizeBytes;
        }

        public String getSha256Hash() {
            return sha256Hash;
        }

        public byte[] getEncryptedContent() {
            return encryptedContent;
        }
    }

    final class StoredOrderDecision {

        private final int authorizerId;
        private final byte[] encryptedComment;
        private final String decisionNonce;
        private final long decisionTimestampMs;
        private final String authorizerSignature;
        private final long decidedAtMs;

        public StoredOrderDecision(
                int authorizerId,
                byte[] encryptedComment,
                String decisionNonce,
                long decisionTimestampMs,
                String authorizerSignature,
                long decidedAtMs) {
            this.authorizerId = authorizerId;
            this.encryptedComment = encryptedComment;
            this.decisionNonce = decisionNonce;
            this.decisionTimestampMs = decisionTimestampMs;
            this.authorizerSignature = authorizerSignature;
            this.decidedAtMs = decidedAtMs;
        }

        public int getAuthorizerId() {
            return authorizerId;
        }

        public byte[] getEncryptedComment() {
            return encryptedComment;
        }

        public String getDecisionNonce() {
            return decisionNonce;
        }

        public long getDecisionTimestampMs() {
            return decisionTimestampMs;
        }

        public String getAuthorizerSignature() {
            return authorizerSignature;
        }

        public long getDecidedAtMs() {
            return decidedAtMs;
        }
    }

    final class StoredOrder {

        private final long orderId;
        private final String folio;
        private final int requesterId;
        private final String requesterUsername;
        private final String statusCode;
        private final byte[] encryptedAmount;
        private final byte[] encryptedBeneficiary;
        private final byte[] encryptedDescription;
        private final String requestNonce;
        private final long requestTimestampMs;
        private final String canonicalOrderHash;
        private final String requesterSignature;
        private final long createdAtMs;
        private final List<StoredOrderFile> files;
        private final StoredOrderDecision decision;

        public StoredOrder(
                long orderId,
                String folio,
                int requesterId,
                String requesterUsername,
                String statusCode,
                byte[] encryptedAmount,
                byte[] encryptedBeneficiary,
                byte[] encryptedDescription,
                String requestNonce,
                long requestTimestampMs,
                String canonicalOrderHash,
                String requesterSignature,
                long createdAtMs,
                List<StoredOrderFile> files,
                StoredOrderDecision decision) {
            this.orderId = orderId;
            this.folio = folio;
            this.requesterId = requesterId;
            this.requesterUsername = requesterUsername;
            this.statusCode = statusCode;
            this.encryptedAmount = encryptedAmount;
            this.encryptedBeneficiary = encryptedBeneficiary;
            this.encryptedDescription = encryptedDescription;
            this.requestNonce = requestNonce;
            this.requestTimestampMs = requestTimestampMs;
            this.canonicalOrderHash = canonicalOrderHash;
            this.requesterSignature = requesterSignature;
            this.createdAtMs = createdAtMs;
            this.files = files == null
                    ? Collections.<StoredOrderFile>emptyList()
                    : Collections.unmodifiableList(new ArrayList<>(files));
            this.decision = decision;
        }

        public long getOrderId() {
            return orderId;
        }

        public String getFolio() {
            return folio;
        }

        public int getRequesterId() {
            return requesterId;
        }

        public String getRequesterUsername() {
            return requesterUsername;
        }

        public String getStatusCode() {
            return statusCode;
        }

        public byte[] getEncryptedAmount() {
            return encryptedAmount;
        }

        public byte[] getEncryptedBeneficiary() {
            return encryptedBeneficiary;
        }

        public byte[] getEncryptedDescription() {
            return encryptedDescription;
        }

        public String getRequestNonce() {
            return requestNonce;
        }

        public long getRequestTimestampMs() {
            return requestTimestampMs;
        }

        public String getCanonicalOrderHash() {
            return canonicalOrderHash;
        }

        public String getRequesterSignature() {
            return requesterSignature;
        }

        public long getCreatedAtMs() {
            return createdAtMs;
        }

        public List<StoredOrderFile> getFiles() {
            return files;
        }

        public StoredOrderDecision getDecision() {
            return decision;
        }
    }
}
