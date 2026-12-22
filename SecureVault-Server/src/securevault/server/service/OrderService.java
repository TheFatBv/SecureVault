package securevault.server.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.AtRestCipherUtil;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.OrderCanonicalUtil;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.net.OrderAttachmentDto;
import securevault.common.net.OrderCreateRequest;
import securevault.common.net.OrderDecisionRequest;
import securevault.common.net.OrderProtocol;
import securevault.common.security.ReadOnceBytes;
import securevault.server.db.OrderStore;
import securevault.server.db.OrderStore.NewOrderDecisionRecord;
import securevault.server.db.OrderStore.NewOrderFileRecord;
import securevault.server.db.OrderStore.NewOrderRecord;
import securevault.server.db.OrderStore.OrderPersistenceException;
import securevault.server.db.OrderStore.StoredOrder;
import securevault.server.db.OrderStore.StoredOrderDecision;
import securevault.server.db.OrderStore.StoredOrderFile;
import securevault.server.domain.BeneficiaryName;
import securevault.server.domain.DecisionComment;
import securevault.server.domain.DomainValidationException;
import securevault.server.domain.OrderAmount;
import securevault.server.domain.OrderDecisionType;
import securevault.server.domain.OrderDescription;
import securevault.server.domain.OrderFolio;
import securevault.server.domain.RoleName;
import securevault.server.domain.ValidatedAttachment;
import securevault.server.domain.ValidatedAttachment.AllowedFileType;
import securevault.server.security.NonceReplayCache;
import securevault.server.security.TokenClaims;
import securevault.server.service.UserPublicKeyLookup.UserKeyInfo;

/**
 * Core security service for financial order creation, encrypted persistence at rest,
 * Segregation of Duties (SoD), Step-Up MFA, and SHA256withRSA Non-Repudiation.
 */
public final class OrderService implements AutoCloseable {

    private static final byte WIPE_BYTE = 0;
    private static final int MIN_VALID_ID = 1;
    private static final int FIRST_FILE_INDEX = 1;
    private static final String AAD_SEP = "|";
    private static final String AAD_AMOUNT = "amount";
    private static final String AAD_BENEFICIARY = "beneficiary";
    private static final String AAD_DESCRIPTION = "description";
    private static final String AAD_COMMENT = "decision_comment";
    private static final String AAD_FILE_NAME_PREFIX = "file_name_";
    private static final String AAD_FILE_CONTENT_PREFIX = "file_content_";

    private static final String ERR_SERVICE_CLOSED = "OrderService is closed and data key was wiped.";
    private static final String ERR_INVALID_KEY_LEN = "Data master key must be exactly 32 bytes (AES-256).";
    private static final String ERR_UNAUTHENTICATED = "Valid authenticated session token is required.";
    private static final String ERR_RBAC_OPERATOR = "RBAC violation: only OPERATOR role can create orders.";
    private static final String ERR_RBAC_AUTHORIZER = "RBAC violation: only AUTHORIZER role can perform this action.";
    private static final String ERR_RBAC_DETAIL = "RBAC violation: insufficient permissions to view this order.";
    private static final String ERR_INVALID_NONCE = "Request nonce is missing or invalid.";
    private static final String ERR_TIMESTAMP_SKEW = "Request timestamp is outside the allowed anti-replay window.";
    private static final String ERR_REPLAY_NONCE = "Replay attack detected: request nonce already used.";
    private static final String ERR_ATTACHMENT_COUNT = "Order must include between 1 and 3 supporting attachments.";
    private static final String ERR_USER_KEY_NOT_FOUND = "Active user RSA public key not found.";
    private static final String ERR_CANONICAL_MISMATCH =
            "Canonical order SHA-256 hash does not match order contents.";
    private static final String ERR_SIGNATURE_FORMAT = "Digital signature is not valid Base64.";
    private static final String ERR_REQUESTER_SIG_INVALID =
            "Invalid SHA256withRSA digital signature from requester (integrity/non-repudiation failure).";
    private static final String ERR_AUTHORIZER_SIG_INVALID =
            "Invalid SHA256withRSA digital signature from authorizer (non-repudiation failure).";
    private static final String ERR_ORDER_NOT_FOUND = "Target financial order was not found.";
    private static final String ERR_ORDER_NOT_PENDING = "Order has already been decided and cannot be modified.";
    private static final String ERR_SOD_VIOLATION =
            "Segregation of Duties violation: an operator cannot authorize or reject their own order.";
    private static final String ERR_MFA_STEP_UP = "Step-Up MFA verification failed: invalid or expired OTP.";
    private static final String ERR_CRYPTO_AT_REST = "Cryptographic error while processing encrypted order data.";

    private static final String LOG_PREFIX = "[Core][Orders] ";

    private final OrderStore orderStore;
    private final UserPublicKeyLookup userKeyLookup;
    private final MfaStepUpVerifier mfaVerifier;
    private final NonceReplayCache nonceCache;
    private final AuditEventHook auditHook;
    private final byte[] dataMasterKey;
    private volatile boolean closed;

    public OrderService(
            OrderStore orderStore,
            UserPublicKeyLookup userKeyLookup,
            MfaStepUpVerifier mfaVerifier,
            NonceReplayCache nonceCache,
            ReadOnceBytes dataMasterKeyContainer,
            AuditEventHook auditHook) {
        this.orderStore = orderStore;
        this.userKeyLookup = userKeyLookup;
        this.mfaVerifier = mfaVerifier;
        this.nonceCache = nonceCache;
        this.auditHook = auditHook == null ? AuditEventHook.NO_OP : auditHook;
        byte[] key = dataMasterKeyContainer.consume();
        if (key.length != AesGcmUtil.AES_KEY_BYTES) {
            Arrays.fill(key, WIPE_BYTE);
            throw new IllegalArgumentException(ERR_INVALID_KEY_LEN);
        }
        this.dataMasterKey = key;
        this.closed = false;
    }

    public Map<String, Object> createOrder(
            TokenClaims claims,
            String sourceIp,
            String requestNonce,
            long requestTimestampMs,
            OrderCreateRequest request) throws OrderSecurityException {
        ensureOpen();
        requireRole(claims, RoleName.OPERATOR, ERR_RBAC_OPERATOR);
        validateAntiReplay(requestNonce, requestTimestampMs);

        OrderFolio folio = OrderFolio.of(request.getFolio());
        OrderAmount amount = OrderAmount.of(request.getAmount());
        BeneficiaryName beneficiary = BeneficiaryName.of(request.getBeneficiary());
        OrderDescription description = OrderDescription.of(request.getDescription());

        List<OrderAttachmentDto> rawFiles = request.getFiles();
        if (rawFiles == null
                || rawFiles.size() < OrderProtocol.MIN_ATTACHMENTS
                || rawFiles.size() > OrderProtocol.MAX_ATTACHMENTS) {
            throw new DomainValidationException(ERR_ATTACHMENT_COUNT);
        }

        List<AllowedFileType> allowlist;
        try {
            allowlist = orderStore.loadAllowedFileTypes();
        } catch (OrderPersistenceException ex) {
            throw new OrderSecurityException(ex.getProtocolCode(), ex.getMessage(), ex);
        }

        List<ValidatedAttachment> validatedFiles = new ArrayList<>(rawFiles.size());
        try {
            List<String> fileHashes = new ArrayList<>(rawFiles.size());
            for (OrderAttachmentDto dto : rawFiles) {
                ValidatedAttachment validated = ValidatedAttachment.validate(dto, allowlist);
                validatedFiles.add(validated);
                fileHashes.add(validated.getSha256Hex());
            }

            String canonicalPayload = OrderCanonicalUtil.buildOrderCreateCanonical(
                    folio.value(),
                    amount.canonicalString(),
                    beneficiary.value(),
                    description.value(),
                    requestNonce,
                    requestTimestampMs,
                    fileHashes
            );

            String expectedCanonicalHash = OrderCanonicalUtil.sha256Hex(canonicalPayload);
            String providedCanonicalHash = request.getCanonicalOrderHash().trim().toLowerCase(Locale.ROOT);
            if (!MessageDigest.isEqual(
                    expectedCanonicalHash.getBytes(StandardCharsets.UTF_8),
                    providedCanonicalHash.getBytes(StandardCharsets.UTF_8))) {
                System.err.println(LOG_PREFIX + "ALERTA: Hash canonico alterado en ORDER_CREATE folio=" + folio.value());
                auditHook.recordEvent(
                        AuditEventHook.EVENT_SIGNATURE_INVALID,
                        claims.getUserId(),
                        AuditEventHook.RESULT_ALERT,
                        sourceIp,
                        "Canonical hash mismatch for folio " + folio.value(),
                        null
                );
                throw new OrderSecurityException(
                        OrderProtocol.CODE_INVALID_SIGNATURE, ERR_CANONICAL_MISMATCH
                );
            }

            PublicKey requesterPubKey = loadActivePublicKey(claims.getUserId());
            boolean sigValid = verifyBase64RsaSignature(
                    requesterPubKey,
                    canonicalPayload.getBytes(StandardCharsets.UTF_8),
                    request.getRequesterSignature()
            );
            if (!sigValid) {
                System.err.println(LOG_PREFIX + "ALERTA: Firma SHA256withRSA invalida en ORDER_CREATE folio=" + folio.value());
                auditHook.recordEvent(
                        AuditEventHook.EVENT_SIGNATURE_INVALID,
                        claims.getUserId(),
                        AuditEventHook.RESULT_ALERT,
                        sourceIp,
                        "Invalid requester SHA256withRSA signature for folio " + folio.value(),
                        null
                );
                throw new OrderSecurityException(
                        OrderProtocol.CODE_INVALID_SIGNATURE, ERR_REQUESTER_SIG_INVALID
                );
            }

            byte[] encAmount = AtRestCipherUtil.encryptUtf8(
                    dataMasterKey, amount.canonicalString(), buildAad(folio.value(), AAD_AMOUNT)
            );
            byte[] encBeneficiary = AtRestCipherUtil.encryptUtf8(
                    dataMasterKey, beneficiary.value(), buildAad(folio.value(), AAD_BENEFICIARY)
            );
            byte[] encDescription = AtRestCipherUtil.encryptUtf8(
                    dataMasterKey, description.value(), buildAad(folio.value(), AAD_DESCRIPTION)
            );

            List<NewOrderFileRecord> fileRecords = new ArrayList<>(validatedFiles.size());
            int index = FIRST_FILE_INDEX;
            for (ValidatedAttachment file : validatedFiles) {
                byte[] encFileName = AtRestCipherUtil.encryptUtf8(
                        dataMasterKey,
                        file.getFileName().value(),
                        buildAad(folio.value(), AAD_FILE_NAME_PREFIX + index)
                );
                byte[] encContent = AtRestCipherUtil.encryptField(
                        dataMasterKey,
                        file.getRawBytes(),
                        buildAad(folio.value(), AAD_FILE_CONTENT_PREFIX + index).getBytes(StandardCharsets.UTF_8)
                );
                fileRecords.add(new NewOrderFileRecord(
                        index,
                        file.getFileTypeId(),
                        file.getMimeType(),
                        encFileName,
                        file.getSizeBytes(),
                        file.getSha256Hex(),
                        encContent
                ));
                index++;
            }

            NewOrderRecord newOrder = new NewOrderRecord(
                    folio.value(),
                    claims.getUserId(),
                    encAmount,
                    encBeneficiary,
                    encDescription,
                    requestNonce,
                    requestTimestampMs,
                    expectedCanonicalHash,
                    request.getRequesterSignature().trim()
            );

            long orderId = orderStore.insertOrderWithFiles(newOrder, fileRecords);
            System.out.println(LOG_PREFIX + "Orden creada, verificada (SHA256withRSA) y cifrada en reposo: orderId="
                    + orderId + ", folio=" + folio.value());

            auditHook.recordEvent(
                    AuditEventHook.EVENT_ORDER_CREATED,
                    claims.getUserId(),
                    AuditEventHook.RESULT_SUCCESS,
                    sourceIp,
                    "Order created and encrypted at rest: folio=" + folio.value(),
                    orderId
            );

            Map<String, Object> result = new LinkedHashMap<>();
            result.put(OrderProtocol.FIELD_ORDER_ID, orderId);
            result.put(OrderProtocol.FIELD_FOLIO, folio.value());
            result.put(OrderProtocol.FIELD_ORDER_STATUS, OrderProtocol.STATUS_PENDING);
            result.put(OrderProtocol.FIELD_CANONICAL_HASH, expectedCanonicalHash);
            return result;
        } catch (CryptoException ex) {
            throw new OrderSecurityException(
                    OrderProtocol.CODE_INTERNAL_ERROR, ERR_CRYPTO_AT_REST, ex
            );
        } catch (OrderPersistenceException ex) {
            throw new OrderSecurityException(ex.getProtocolCode(), ex.getMessage(), ex);
        } finally {
            for (ValidatedAttachment file : validatedFiles) {
                file.close();
            }
        }
    }

    public Map<String, Object> listPendingOrders(TokenClaims claims, int page, int pageSize)
            throws OrderSecurityException {
        ensureOpen();
        requireRole(claims, RoleName.AUTHORIZER, ERR_RBAC_AUTHORIZER);

        int safePage = page < OrderProtocol.DEFAULT_PAGE ? OrderProtocol.DEFAULT_PAGE : page;
        int safeSize = pageSize < MIN_VALID_ID
                ? OrderProtocol.DEFAULT_PAGE_SIZE
                : Math.min(pageSize, OrderProtocol.MAX_PAGE_SIZE);
        int offset = (safePage - 1) * safeSize;

        try {
            List<StoredOrder> pending = orderStore.findPendingOrders(safeSize, offset);
            List<Map<String, Object>> items = new ArrayList<>(pending.size());
            for (StoredOrder order : pending) {
                items.add(buildOrderSummaryMap(order));
            }
            Map<String, Object> result = new LinkedHashMap<>();
            result.put(OrderProtocol.FIELD_PAGE, safePage);
            result.put(OrderProtocol.FIELD_PAGE_SIZE, safeSize);
            result.put(OrderProtocol.FIELD_ORDERS, items);
            return result;
        } catch (OrderPersistenceException ex) {
            throw new OrderSecurityException(ex.getProtocolCode(), ex.getMessage(), ex);
        } catch (CryptoException ex) {
            throw new OrderSecurityException(
                    OrderProtocol.CODE_INTERNAL_ERROR, ERR_CRYPTO_AT_REST, ex
            );
        }
    }

    public Map<String, Object> getOrderDetail(TokenClaims claims, long orderId)
            throws OrderSecurityException {
        ensureOpen();
        requireAuthenticated(claims);
        if (orderId < MIN_VALID_ID) {
            throw new DomainValidationException(ERR_ORDER_NOT_FOUND);
        }

        StoredOrder order = loadOrderOrThrow(orderId);
        boolean isAuthorizer = RoleName.AUTHORIZER.equals(claims.getRole());
        boolean isOwnerOperator = RoleName.OPERATOR.equals(claims.getRole())
                && order.getRequesterId() == claims.getUserId();
        if (!isAuthorizer && !isOwnerOperator) {
            throw new OrderSecurityException(OrderProtocol.CODE_FORBIDDEN, ERR_RBAC_DETAIL);
        }

        try {
            String amount = AtRestCipherUtil.decryptUtf8(
                    dataMasterKey, order.getEncryptedAmount(), buildAad(order.getFolio(), AAD_AMOUNT)
            );
            String beneficiary = AtRestCipherUtil.decryptUtf8(
                    dataMasterKey, order.getEncryptedBeneficiary(), buildAad(order.getFolio(), AAD_BENEFICIARY)
            );
            String description = AtRestCipherUtil.decryptUtf8(
                    dataMasterKey, order.getEncryptedDescription(), buildAad(order.getFolio(), AAD_DESCRIPTION)
            );

            List<Map<String, Object>> fileViews = new ArrayList<>(order.getFiles().size());
            List<String> fileHashes = new ArrayList<>(order.getFiles().size());
            for (StoredOrderFile file : order.getFiles()) {
                String filename = AtRestCipherUtil.decryptUtf8(
                        dataMasterKey,
                        file.getEncryptedFilename(),
                        buildAad(order.getFolio(), AAD_FILE_NAME_PREFIX + file.getFileIndex())
                );
                fileHashes.add(file.getSha256Hash());
                Map<String, Object> fm = new LinkedHashMap<>();
                fm.put(OrderProtocol.FIELD_FILE_INDEX, file.getFileIndex());
                fm.put(OrderProtocol.FIELD_FILENAME, filename);
                fm.put(OrderProtocol.FIELD_MIME_TYPE, file.getMimeType());
                fm.put(OrderProtocol.FIELD_SIZE_BYTES, file.getSizeBytes());
                fm.put(OrderProtocol.FIELD_SHA256, file.getSha256Hash());
                fileViews.add(fm);
            }

            boolean requesterSignatureValid = verifyStoredRequesterSignature(
                    order, amount, beneficiary, description, fileHashes
            );

            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put(OrderProtocol.FIELD_ORDER_ID, order.getOrderId());
            detail.put(OrderProtocol.FIELD_FOLIO, order.getFolio());
            detail.put(OrderProtocol.FIELD_REQUESTER_ID, order.getRequesterId());
            detail.put(OrderProtocol.FIELD_REQUESTER_USERNAME, order.getRequesterUsername());
            detail.put(OrderProtocol.FIELD_ORDER_STATUS, order.getStatusCode());
            detail.put(OrderProtocol.FIELD_AMOUNT, amount);
            detail.put(OrderProtocol.FIELD_BENEFICIARY, beneficiary);
            detail.put(OrderProtocol.FIELD_DESCRIPTION, description);
            detail.put(OrderProtocol.FIELD_CANONICAL_HASH, order.getCanonicalOrderHash());
            detail.put(OrderProtocol.FIELD_REQUESTER_SIGNATURE, order.getRequesterSignature());
            detail.put(OrderProtocol.FIELD_REQUESTER_SIGNATURE_VALID, requesterSignatureValid);
            detail.put(OrderProtocol.FIELD_CREATED_AT_MS, order.getCreatedAtMs());
            detail.put(OrderProtocol.FIELD_FILES, fileViews);

            StoredOrderDecision dec = order.getDecision();
            if (dec != null) {
                String comment = dec.getEncryptedComment() == null
                        ? ""
                        : AtRestCipherUtil.decryptUtf8(
                                dataMasterKey,
                                dec.getEncryptedComment(),
                                buildAad(order.getFolio(), AAD_COMMENT)
                        );
                detail.put(OrderProtocol.FIELD_AUTHORIZER_ID, dec.getAuthorizerId());
                detail.put(OrderProtocol.FIELD_COMMENT, comment);
                detail.put(OrderProtocol.FIELD_AUTHORIZER_SIGNATURE, dec.getAuthorizerSignature());
                detail.put(OrderProtocol.FIELD_DECIDED_AT_MS, dec.getDecidedAtMs());
            }
            return detail;
        } catch (CryptoException ex) {
            throw new OrderSecurityException(
                    OrderProtocol.CODE_INTERNAL_ERROR, ERR_CRYPTO_AT_REST, ex
            );
        }
    }

    public Map<String, Object> decideOrder(
            TokenClaims claims,
            String sourceIp,
            String decisionNonce,
            long decisionTimestampMs,
            OrderDecisionRequest request) throws OrderSecurityException {
        ensureOpen();
        requireRole(claims, RoleName.AUTHORIZER, ERR_RBAC_AUTHORIZER);
        validateAntiReplay(decisionNonce, decisionTimestampMs);

        if (request.getOrderId() < MIN_VALID_ID) {
            throw new DomainValidationException(ERR_ORDER_NOT_FOUND);
        }
        OrderDecisionType decisionType = OrderDecisionType.of(request.getDecision());
        DecisionComment comment = DecisionComment.of(request.getComment());

        StoredOrder order = loadOrderOrThrow(request.getOrderId());

        if (order.getRequesterId() == claims.getUserId()) {
            System.err.println(LOG_PREFIX + "ALERTA: Violacion de Segregacion de Funciones (SoD) userId="
                    + claims.getUserId() + ", orderId=" + order.getOrderId());
            auditHook.recordEvent(
                    AuditEventHook.EVENT_SOD_VIOLATION,
                    claims.getUserId(),
                    AuditEventHook.RESULT_ALERT,
                    sourceIp,
                    "Authorizer attempted to decide own orderId=" + order.getOrderId(),
                    order.getOrderId()
            );
            throw new OrderSecurityException(OrderProtocol.CODE_SOD_VIOLATION, ERR_SOD_VIOLATION);
        }

        if (!OrderProtocol.STATUS_PENDING.equals(order.getStatusCode())) {
            throw new OrderSecurityException(OrderProtocol.CODE_BAD_REQUEST, ERR_ORDER_NOT_PENDING);
        }

        String canonicalDecision = OrderCanonicalUtil.buildOrderDecisionCanonical(
                order.getOrderId(),
                order.getFolio(),
                order.getCanonicalOrderHash(),
                decisionType.value(),
                comment.value(),
                decisionNonce,
                decisionTimestampMs
        );

        // Verify SHA256withRSA non-repudiation signature BEFORE consuming the one-time OTP
        // so an invalid local keystore does not burn a valid Step-Up MFA code.
        PublicKey authorizerPubKey = loadActivePublicKey(claims.getUserId());
        boolean sigValid = verifyBase64RsaSignature(
                authorizerPubKey,
                canonicalDecision.getBytes(StandardCharsets.UTF_8),
                request.getAuthorizerSignature()
        );
        if (!sigValid) {
            System.err.println(LOG_PREFIX + "ALERTA: Firma SHA256withRSA invalida en ORDER_DECIDE orderId="
                    + order.getOrderId());
            auditHook.recordEvent(
                    AuditEventHook.EVENT_SIGNATURE_INVALID,
                    claims.getUserId(),
                    AuditEventHook.RESULT_ALERT,
                    sourceIp,
                    "Invalid authorizer SHA256withRSA signature for orderId=" + order.getOrderId(),
                    order.getOrderId()
            );
            throw new OrderSecurityException(
                    OrderProtocol.CODE_INVALID_SIGNATURE, ERR_AUTHORIZER_SIG_INVALID
            );
        }

        if (mfaVerifier == null
                || !mfaVerifier.verifyStepUpOtp(
                        claims.getUserId(), request.getMfaChallengeId(), request.getOtpCode())) {
            System.err.println(LOG_PREFIX + "ALERTA: Fallo Step-Up MFA en ORDER_DECIDE userId=" + claims.getUserId());
            auditHook.recordEvent(
                    AuditEventHook.EVENT_MFA_FAILED,
                    claims.getUserId(),
                    AuditEventHook.RESULT_DENIED,
                    sourceIp,
                    "Step-Up MFA failed for orderId=" + order.getOrderId(),
                    order.getOrderId()
            );
            throw new OrderSecurityException(OrderProtocol.CODE_UNAUTHORIZED, ERR_MFA_STEP_UP);
        }

        try {
            byte[] encryptedComment = comment.isEmpty()
                    ? null
                    : AtRestCipherUtil.encryptUtf8(
                            dataMasterKey, comment.value(), buildAad(order.getFolio(), AAD_COMMENT)
                    );

            NewOrderDecisionRecord record = new NewOrderDecisionRecord(
                    order.getOrderId(),
                    claims.getUserId(),
                    decisionType.targetOrderStatusCode(),
                    encryptedComment,
                    decisionNonce,
                    decisionTimestampMs,
                    request.getAuthorizerSignature().trim()
            );
            orderStore.recordDecisionAndUpdateStatus(record);

            String auditEvent = decisionType.isApproved()
                    ? AuditEventHook.EVENT_ORDER_AUTHORIZED
                    : AuditEventHook.EVENT_ORDER_REJECTED;
            System.out.println(LOG_PREFIX + "Dictamen registrado con No Repudio (MFA + SHA256withRSA): orderId="
                    + order.getOrderId() + ", status=" + decisionType.targetOrderStatusCode());

            auditHook.recordEvent(
                    auditEvent,
                    claims.getUserId(),
                    AuditEventHook.RESULT_SUCCESS,
                    sourceIp,
                    "Order decided: folio=" + order.getFolio() + ", decision=" + decisionType.value(),
                    order.getOrderId()
            );

            Map<String, Object> result = new LinkedHashMap<>();
            result.put(OrderProtocol.FIELD_ORDER_ID, order.getOrderId());
            result.put(OrderProtocol.FIELD_FOLIO, order.getFolio());
            result.put(OrderProtocol.FIELD_DECISION, decisionType.value());
            result.put(OrderProtocol.FIELD_ORDER_STATUS, decisionType.targetOrderStatusCode());
            return result;
        } catch (CryptoException ex) {
            throw new OrderSecurityException(
                    OrderProtocol.CODE_INTERNAL_ERROR, ERR_CRYPTO_AT_REST, ex
            );
        } catch (OrderPersistenceException ex) {
            throw new OrderSecurityException(ex.getProtocolCode(), ex.getMessage(), ex);
        }
    }

    @Override
    public void close() {
        if (!closed) {
            Arrays.fill(dataMasterKey, WIPE_BYTE);
            closed = true;
        }
    }

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException(ERR_SERVICE_CLOSED);
        }
    }

    private static void requireAuthenticated(TokenClaims claims) throws OrderSecurityException {
        if (claims == null || claims.getUserId() < MIN_VALID_ID || claims.getRole() == null) {
            throw new OrderSecurityException(OrderProtocol.CODE_UNAUTHORIZED, ERR_UNAUTHENTICATED);
        }
    }

    private static void requireRole(TokenClaims claims, String requiredRole, String errorMsg)
            throws OrderSecurityException {
        requireAuthenticated(claims);
        if (!requiredRole.equals(claims.getRole())) {
            throw new OrderSecurityException(OrderProtocol.CODE_FORBIDDEN, errorMsg);
        }
    }

    private void validateAntiReplay(String nonce, long timestampMs) throws OrderSecurityException {
        if (nonce == null || nonce.trim().isEmpty()) {
            throw new OrderSecurityException(OrderProtocol.CODE_BAD_REQUEST, ERR_INVALID_NONCE);
        }
        if (Math.abs(System.currentTimeMillis() - timestampMs) > OrderProtocol.CLIENT_MAX_CLOCK_SKEW_MS) {
            throw new OrderSecurityException(OrderProtocol.CODE_REPLAY_DETECTED, ERR_TIMESTAMP_SKEW);
        }
        if (!nonceCache.registerIfFresh(nonce.trim(), OrderProtocol.CLIENT_NONCE_TTL_MS)) {
            throw new OrderSecurityException(OrderProtocol.CODE_REPLAY_DETECTED, ERR_REPLAY_NONCE);
        }
    }

    private StoredOrder loadOrderOrThrow(long orderId) throws OrderSecurityException {
        try {
            Optional<StoredOrder> opt = orderStore.findOrderById(orderId);
            if (!opt.isPresent()) {
                throw new OrderSecurityException(OrderProtocol.CODE_BAD_REQUEST, ERR_ORDER_NOT_FOUND);
            }
            return opt.get();
        } catch (OrderPersistenceException ex) {
            throw new OrderSecurityException(ex.getProtocolCode(), ex.getMessage(), ex);
        }
    }

    private PublicKey loadActivePublicKey(int userId) throws OrderSecurityException {
        Optional<UserKeyInfo> keyInfoOpt = userKeyLookup.findActiveUserKey(userId);
        if (!keyInfoOpt.isPresent()) {
            throw new OrderSecurityException(OrderProtocol.CODE_UNAUTHORIZED, ERR_USER_KEY_NOT_FOUND);
        }
        try {
            byte[] encoded = Base64.getDecoder().decode(keyInfoOpt.get().getRsaPublicKeyBase64().trim());
            return RsaCryptoUtil.decodePublicKeyX509(encoded);
        } catch (IllegalArgumentException | CryptoException ex) {
            throw new OrderSecurityException(
                    OrderProtocol.CODE_INTERNAL_ERROR, ERR_USER_KEY_NOT_FOUND, ex
            );
        }
    }

    private boolean verifyBase64RsaSignature(PublicKey publicKey, byte[] data, String signatureBase64)
            throws OrderSecurityException {
        if (signatureBase64 == null || signatureBase64.trim().isEmpty()) {
            return false;
        }
        byte[] sigBytes;
        try {
            sigBytes = Base64.getDecoder().decode(signatureBase64.trim());
        } catch (IllegalArgumentException ex) {
            throw new OrderSecurityException(
                    OrderProtocol.CODE_INVALID_SIGNATURE, ERR_SIGNATURE_FORMAT, ex
            );
        }
        try {
            return RsaCryptoUtil.verifySha256WithRsa(publicKey, data, sigBytes);
        } catch (CryptoException ex) {
            throw new OrderSecurityException(
                    OrderProtocol.CODE_INVALID_SIGNATURE, ERR_REQUESTER_SIG_INVALID, ex
            );
        }
    }

    private boolean verifyStoredRequesterSignature(
            StoredOrder order,
            String amount,
            String beneficiary,
            String description,
            List<String> fileHashes) {
        if (fileHashes.isEmpty()) {
            return false;
        }
        try {
            String canonical = OrderCanonicalUtil.buildOrderCreateCanonical(
                    order.getFolio(),
                    amount,
                    beneficiary,
                    description,
                    order.getRequestNonce(),
                    order.getRequestTimestampMs(),
                    fileHashes
            );
            String computedHash = OrderCanonicalUtil.sha256Hex(canonical);
            if (!MessageDigest.isEqual(
                    computedHash.getBytes(StandardCharsets.UTF_8),
                    order.getCanonicalOrderHash().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8))) {
                return false;
            }
            PublicKey requesterPubKey = loadActivePublicKey(order.getRequesterId());
            return verifyBase64RsaSignature(
                    requesterPubKey,
                    canonical.getBytes(StandardCharsets.UTF_8),
                    order.getRequesterSignature()
            );
        } catch (CryptoException | OrderSecurityException ex) {
            return false;
        }
    }

    private Map<String, Object> buildOrderSummaryMap(StoredOrder order) throws CryptoException {
        String amount = AtRestCipherUtil.decryptUtf8(
                dataMasterKey, order.getEncryptedAmount(), buildAad(order.getFolio(), AAD_AMOUNT)
        );
        String beneficiary = AtRestCipherUtil.decryptUtf8(
                dataMasterKey, order.getEncryptedBeneficiary(), buildAad(order.getFolio(), AAD_BENEFICIARY)
        );
        String description = AtRestCipherUtil.decryptUtf8(
                dataMasterKey, order.getEncryptedDescription(), buildAad(order.getFolio(), AAD_DESCRIPTION)
        );

        Map<String, Object> item = new LinkedHashMap<>();
        item.put(OrderProtocol.FIELD_ORDER_ID, order.getOrderId());
        item.put(OrderProtocol.FIELD_FOLIO, order.getFolio());
        item.put(OrderProtocol.FIELD_REQUESTER_ID, order.getRequesterId());
        item.put(OrderProtocol.FIELD_REQUESTER_USERNAME, order.getRequesterUsername());
        item.put(OrderProtocol.FIELD_ORDER_STATUS, order.getStatusCode());
        item.put(OrderProtocol.FIELD_AMOUNT, amount);
        item.put(OrderProtocol.FIELD_BENEFICIARY, beneficiary);
        item.put(OrderProtocol.FIELD_DESCRIPTION, description);
        item.put(OrderProtocol.FIELD_CREATED_AT_MS, order.getCreatedAtMs());
        return item;
    }

    private static String buildAad(String folio, String field) {
        return folio + AAD_SEP + field;
    }
}
