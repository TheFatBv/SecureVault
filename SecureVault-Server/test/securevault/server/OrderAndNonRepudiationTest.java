package securevault.server;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.sql.Timestamp;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.AtRestCipherUtil;
import securevault.common.crypto.CryptoException;
import securevault.common.crypto.OrderCanonicalUtil;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.net.M2mProtocol;
import securevault.common.net.OrderAttachmentDto;
import securevault.common.net.OrderCreateRequest;
import securevault.common.net.OrderDecisionRequest;
import securevault.common.net.OrderProtocol;
import securevault.common.security.ReadOnceBytes;
import securevault.common.security.ReadOnceChars;
import securevault.common.util.MiniJson;
import securevault.server.db.FileTypeRepository;
import securevault.server.db.OrderStore;
import securevault.server.db.RevokedTokenStore;
import securevault.server.db.UserAuthStore;
import securevault.server.db.UserRepository;
import securevault.server.domain.AttachmentFileName;
import securevault.server.domain.DecisionComment;
import securevault.server.domain.DomainValidationException;
import securevault.server.domain.OrderDecisionType;
import securevault.server.domain.RoleName;
import securevault.server.domain.TokenId;
import securevault.server.domain.Username;
import securevault.server.domain.ValidatedAttachment;
import securevault.server.domain.ValidatedAttachment.AllowedFileType;
import securevault.server.net.CoreRouterHandler;
import securevault.server.security.CoreAuthService;
import securevault.server.security.MfaChallengeStore;
import securevault.server.security.MfaDeliveryService;
import securevault.server.security.NonceReplayCache;
import securevault.server.security.PasswordHashUtil;
import securevault.server.security.RbacPolicy;
import securevault.server.security.TokenClaims;
import securevault.server.security.TokenManager;
import securevault.server.service.AuditEventHook;
import securevault.server.service.MfaStepUpVerifier;
import securevault.server.service.OrderActionDispatcher;
import securevault.server.service.OrderService;
import securevault.server.service.UserPublicKeyLookup;

/**
 * Day 5 security test suite:
 * - AES-256-GCM encryption at rest (random IV + AAD + tamper detection)
 * - Attachment Magic Bytes & SHA-256 validation
 * - Order creation with SHA256withRSA verification and encrypted persistence
 * - Tampered order payload / 1-bit altered signature rejection (403_INVALID_SIGNATURE)
 * - RBAC & anti-IDOR isolation (403_FORBIDDEN)
 * - Replay protection (409_REPLAY_DETECTED)
 * - Segregation of Duties enforcement (403_SOD_VIOLATION)
 * - Step-Up MFA & Authorizer Non-Repudiation (401_UNAUTHORIZED / 403_INVALID_SIGNATURE / 200_OK)
 */
public final class OrderAndNonRepudiationTest {

    private static final String LOOPBACK = "127.0.0.1";
    private static final String VALID_STEP_UP_OTP = "482910";
    private static final String WRONG_STEP_UP_OTP = "000000";
    private static final byte[] SAMPLE_PDF_BYTES = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
            .getBytes(StandardCharsets.UTF_8);
    private static final byte[] FAKE_EXE_BYTES = "MZ\u0090\u0000FAKE_EXECUTABLE_CONTENT"
            .getBytes(StandardCharsets.ISO_8859_1);

    private OrderAndNonRepudiationTest() {
    }

    public static void main(String[] args) throws Exception {
        testAtRestCipherRandomIvAndAadTamper();
        testAttachmentMagicBytesAndPrimitives();
        testOrderLifecycleAndSecurityControls();
        testEndToEndHybridAuthPlusOrderFlow();
        System.out.println("[TEST OK] Todas las pruebas de Ordenes, Cifrado en Reposo, SoD, No Repudio e integracion Dia 4+5 pasaron.");
    }

    private static void testAtRestCipherRandomIvAndAadTamper() throws Exception {
        byte[] key = AesGcmUtil.generateRandomKey();
        byte[] blob1 = AtRestCipherUtil.encryptUtf8(key, "15000.50", "ORD-2026-000001|amount");
        byte[] blob2 = AtRestCipherUtil.encryptUtf8(key, "15000.50", "ORD-2026-000001|amount");

        assertTrue(!Arrays.equals(blob1, blob2), "Two AES-GCM encryptions must use unique random IVs.");
        assertEquals("15000.50", AtRestCipherUtil.decryptUtf8(key, blob1, "ORD-2026-000001|amount"),
                "At-rest decryption must recover original plaintext.");

        boolean aadFailed = false;
        try {
            AtRestCipherUtil.decryptUtf8(key, blob1, "ORD-2026-999999|amount");
        } catch (CryptoException ex) {
            aadFailed = true;
        }
        assertTrue(aadFailed, "Mismatched AAD must fail GCM tag verification.");

        byte[] tampered = Arrays.copyOf(blob1, blob1.length);
        tampered[tampered.length - 1] ^= 0x01;
        boolean bitFlipFailed = false;
        try {
            AtRestCipherUtil.decryptUtf8(key, tampered, "ORD-2026-000001|amount");
        } catch (CryptoException ex) {
            bitFlipFailed = true;
        }
        assertTrue(bitFlipFailed, "Flipping 1 bit in at-rest ciphertext must fail GCM verification.");
        AesGcmUtil.wipe(key);
    }

    private static void testAttachmentMagicBytesAndPrimitives() throws Exception {
        List<AllowedFileType> allowlist = FileTypeRepository.defaultAllowlist();
        OrderAttachmentDto validPdf = buildAttachmentDto("factura_01.pdf", "application/pdf", SAMPLE_PDF_BYTES);
        try (ValidatedAttachment validated = ValidatedAttachment.validate(validPdf, allowlist)) {
            assertEquals("factura_01.pdf", validated.getFileName().value(), "Valid PDF filename.");
            assertEquals(SAMPLE_PDF_BYTES.length, validated.getSizeBytes(), "Valid PDF size.");
        }

        OrderAttachmentDto exeDisguisedAsPdf = buildAttachmentDto("malicioso.pdf", "application/pdf", FAKE_EXE_BYTES);
        boolean magicRejected = false;
        try (ValidatedAttachment ignored = ValidatedAttachment.validate(exeDisguisedAsPdf, allowlist)) {
            // Expected rejection
        } catch (DomainValidationException ex) {
            magicRejected = true;
        }
        assertTrue(magicRejected, "Executable renamed to .pdf must be rejected by Magic Bytes check.");

        boolean traversalRejected = false;
        try {
            AttachmentFileName.of("../secret.pdf");
        } catch (DomainValidationException ex) {
            traversalRejected = true;
        }
        assertTrue(traversalRejected, "Path traversal filename must be rejected.");

        assertEquals("AUTHORIZED", OrderDecisionType.of("approved").targetOrderStatusCode(),
                "APPROVED maps to AUTHORIZED.");
        assertEquals("REJECTED", OrderDecisionType.of("REJECTED").targetOrderStatusCode(),
                "REJECTED maps to REJECTED.");
        assertEquals("Aprobada conforme a factura.", DecisionComment.of("  Aprobada conforme a factura. ").value(),
                "Valid decision comment.");
    }

    private static void testOrderLifecycleAndSecurityControls() throws Exception {
        KeyPair operatorKeys = RsaCryptoUtil.generateKeyPair();
        KeyPair authorizerKeys = RsaCryptoUtil.generateKeyPair();
        byte[] masterKey = AesGcmUtil.generateRandomKey();

        InMemoryOrderStore store = new InMemoryOrderStore();
        List<String> recordedAuditEvents = new ArrayList<>();

        Map<Integer, UserPublicKeyLookup.UserKeyInfo> keyDir = new HashMap<>();
        keyDir.put(1, new UserPublicKeyLookup.UserKeyInfo(
                1, "operator1", RoleName.OPERATOR,
                Base64.getEncoder().encodeToString(operatorKeys.getPublic().getEncoded())
        ));
        keyDir.put(2, new UserPublicKeyLookup.UserKeyInfo(
                2, "authorizer1", RoleName.AUTHORIZER,
                Base64.getEncoder().encodeToString(authorizerKeys.getPublic().getEncoded())
        ));

        UserPublicKeyLookup keyLookup = userId -> Optional.ofNullable(keyDir.get(userId));
        MfaStepUpVerifier mfaVerifier = (userId, otp) -> userId == 2 && VALID_STEP_UP_OTP.equals(otp);
        AuditEventHook auditHook = (eventCode, userId, result, ip, details, orderId) ->
                recordedAuditEvents.add(eventCode + ":" + result);

        TokenClaims operatorClaims = new TokenClaims("jti-op-1", 1, "operator1", RoleName.OPERATOR, 1000L, 9999999999L);
        TokenClaims otherOperatorClaims = new TokenClaims("jti-op-9", 9, "operator9", RoleName.OPERATOR, 1000L, 9999999999L);
        TokenClaims authorizerClaims = new TokenClaims("jti-au-2", 2, "authorizer1", RoleName.AUTHORIZER, 1000L, 9999999999L);
        TokenClaims selfApproveClaims = new TokenClaims("jti-sod-1", 1, "operator1", RoleName.AUTHORIZER, 1000L, 9999999999L);

        try (OrderService service = new OrderService(
                store,
                keyLookup,
                mfaVerifier,
                new NonceReplayCache(),
                new ReadOnceBytes(masterKey),
                auditHook)) {
            AesGcmUtil.wipe(masterKey);
            OrderActionDispatcher dispatcher = new OrderActionDispatcher(service);

            // 1. Valid ORDER_CREATE signed by Operator
            String nonce1 = UUID.randomUUID().toString();
            long ts1 = System.currentTimeMillis();
            OrderAttachmentDto pdfDto = buildAttachmentDto("soporte_transferencia.pdf", "application/pdf", SAMPLE_PDF_BYTES);
            OrderCreateRequest validCreateReq = buildSignedOrderCreate(
                    "ORD-2026-000101",
                    "25400.75",
                    "Proveedora Industrial SA",
                    "Pago de factura de servidores criticos",
                    nonce1,
                    ts1,
                    Collections.singletonList(pdfDto),
                    operatorKeys
            );

            Map<String, Object> createResp = dispatcher.dispatch(
                    OrderProtocol.ACTION_ORDER_CREATE, operatorClaims, LOOPBACK, nonce1, ts1, validCreateReq.toMap()
            );
            assertEquals(OrderProtocol.CODE_OK, createResp.get(M2mProtocol.FIELD_CODE),
                    "Valid signed order by OPERATOR must succeed.");

            @SuppressWarnings("unchecked")
            Map<String, Object> createData = (Map<String, Object>) createResp.get(M2mProtocol.FIELD_DATA);
            long orderId = ((Number) createData.get(OrderProtocol.FIELD_ORDER_ID)).longValue();

            // Verify data at rest is encrypted (plaintext must NOT appear in raw stored bytes)
            OrderStore.StoredOrder stored = store.findOrderById(orderId).get();
            String rawAmountStr = new String(stored.getEncryptedAmount(), StandardCharsets.ISO_8859_1);
            String rawBenefStr = new String(stored.getEncryptedBeneficiary(), StandardCharsets.ISO_8859_1);
            assertTrue(!rawAmountStr.contains("25400"), "Stored amount must be encrypted at rest.");
            assertTrue(!rawBenefStr.contains("Proveedora"), "Stored beneficiary must be encrypted at rest.");

            // 2. Replay attack with same nonce -> 409_REPLAY_DETECTED
            Map<String, Object> replayResp = dispatcher.dispatch(
                    OrderProtocol.ACTION_ORDER_CREATE, operatorClaims, LOOPBACK, nonce1, ts1, validCreateReq.toMap()
            );
            assertEquals(OrderProtocol.CODE_REPLAY_DETECTED, replayResp.get(M2mProtocol.FIELD_CODE),
                    "Reused nonce must be rejected with 409_REPLAY_DETECTED.");

            // 3. Proof 3 style attack: alter 1 bit in RSA signature -> 403_INVALID_SIGNATURE
            String nonceTamper = UUID.randomUUID().toString();
            long tsTamper = System.currentTimeMillis();
            OrderCreateRequest signedForTamper = buildSignedOrderCreate(
                    "ORD-2026-000102",
                    "5000.00",
                    "Proveedor Legitimo",
                    "Prueba de integridad de firma digital",
                    nonceTamper,
                    tsTamper,
                    Collections.singletonList(pdfDto),
                    operatorKeys
            );
            byte[] sigBytes = Base64.getDecoder().decode(signedForTamper.getRequesterSignature());
            sigBytes[0] ^= 0x01;
            OrderCreateRequest tamperedSigReq = new OrderCreateRequest(
                    signedForTamper.getFolio(),
                    signedForTamper.getAmount(),
                    signedForTamper.getBeneficiary(),
                    signedForTamper.getDescription(),
                    signedForTamper.getFiles(),
                    signedForTamper.getCanonicalOrderHash(),
                    Base64.getEncoder().encodeToString(sigBytes)
            );
            Map<String, Object> tamperResp = dispatcher.dispatch(
                    OrderProtocol.ACTION_ORDER_CREATE, operatorClaims, LOOPBACK,
                    nonceTamper, tsTamper, tamperedSigReq.toMap()
            );
            assertEquals(OrderProtocol.CODE_INVALID_SIGNATURE, tamperResp.get(M2mProtocol.FIELD_CODE),
                    "1-bit tampered order signature must be rejected with 403_INVALID_SIGNATURE.");

            // 4. RBAC: Authorizer cannot create orders; Operator cannot list pending or view other's order (IDOR)
            Map<String, Object> rbacCreate = dispatcher.dispatch(
                    OrderProtocol.ACTION_ORDER_CREATE, authorizerClaims, LOOPBACK,
                    UUID.randomUUID().toString(), System.currentTimeMillis(), validCreateReq.toMap()
            );
            assertEquals(OrderProtocol.CODE_FORBIDDEN, rbacCreate.get(M2mProtocol.FIELD_CODE),
                    "AUTHORIZER cannot invoke ORDER_CREATE.");

            Map<String, Object> idorDetail = dispatcher.dispatch(
                    OrderProtocol.ACTION_ORDER_GET_DETAIL, otherOperatorClaims, LOOPBACK,
                    UUID.randomUUID().toString(), System.currentTimeMillis(),
                    singletonMap(OrderProtocol.FIELD_ORDER_ID, orderId)
            );
            assertEquals(OrderProtocol.CODE_FORBIDDEN, idorDetail.get(M2mProtocol.FIELD_CODE),
                    "Another OPERATOR cannot read someone else's order.");

            // 5. Authorizer retrieves order detail and sees requesterSignatureValid == true
            Map<String, Object> detailResp = dispatcher.dispatch(
                    OrderProtocol.ACTION_ORDER_GET_DETAIL, authorizerClaims, LOOPBACK,
                    UUID.randomUUID().toString(), System.currentTimeMillis(),
                    singletonMap(OrderProtocol.FIELD_ORDER_ID, orderId)
            );
            assertEquals(OrderProtocol.CODE_OK, detailResp.get(M2mProtocol.FIELD_CODE),
                    "AUTHORIZER can view pending order detail.");
            @SuppressWarnings("unchecked")
            Map<String, Object> detailData = (Map<String, Object>) detailResp.get(M2mProtocol.FIELD_DATA);
            assertEquals(Boolean.TRUE, detailData.get(OrderProtocol.FIELD_REQUESTER_SIGNATURE_VALID),
                    "Requester RSA signature must verify as valid in order detail.");
            assertEquals("25400.75", detailData.get(OrderProtocol.FIELD_AMOUNT),
                    "Decrypted amount must match original.");

            // 6. Segregation of Duties: creator attempting to decide own order -> 403_SOD_VIOLATION
            String sodNonce = UUID.randomUUID().toString();
            long sodTs = System.currentTimeMillis();
            OrderDecisionRequest sodReq = buildSignedDecision(
                    orderId, stored.getFolio(), stored.getCanonicalOrderHash(),
                    OrderProtocol.DECISION_APPROVED, "Autoaprobacion ilegal",
                    VALID_STEP_UP_OTP, sodNonce, sodTs, operatorKeys
            );
            Map<String, Object> sodResp = dispatcher.dispatch(
                    OrderProtocol.ACTION_ORDER_DECIDE, selfApproveClaims, LOOPBACK, sodNonce, sodTs, sodReq.toMap()
            );
            assertEquals(OrderProtocol.CODE_SOD_VIOLATION, sodResp.get(M2mProtocol.FIELD_CODE),
                    "Creator deciding own order must be blocked with 403_SOD_VIOLATION.");

            // 7. Step-Up MFA failure -> 401_UNAUTHORIZED
            String badMfaNonce = UUID.randomUUID().toString();
            long badMfaTs = System.currentTimeMillis();
            OrderDecisionRequest badMfaReq = buildSignedDecision(
                    orderId, stored.getFolio(), stored.getCanonicalOrderHash(),
                    OrderProtocol.DECISION_APPROVED, "Intento con OTP invalido",
                    WRONG_STEP_UP_OTP, badMfaNonce, badMfaTs, authorizerKeys
            );
            Map<String, Object> badMfaResp = dispatcher.dispatch(
                    OrderProtocol.ACTION_ORDER_DECIDE, authorizerClaims, LOOPBACK,
                    badMfaNonce, badMfaTs, badMfaReq.toMap()
            );
            assertEquals(OrderProtocol.CODE_UNAUTHORIZED, badMfaResp.get(M2mProtocol.FIELD_CODE),
                    "Invalid Step-Up OTP must be rejected with 401_UNAUTHORIZED.");

            // 8. Valid ORDER_DECIDE by Authorizer (MFA + SHA256withRSA Non-Repudiation) -> 200_OK
            String decideNonce = UUID.randomUUID().toString();
            long decideTs = System.currentTimeMillis();
            OrderDecisionRequest validDecideReq = buildSignedDecision(
                    orderId, stored.getFolio(), stored.getCanonicalOrderHash(),
                    OrderProtocol.DECISION_APPROVED, "Verificado contra soporte PDF",
                    VALID_STEP_UP_OTP, decideNonce, decideTs, authorizerKeys
            );
            Map<String, Object> decideResp = dispatcher.dispatch(
                    OrderProtocol.ACTION_ORDER_DECIDE, authorizerClaims, LOOPBACK,
                    decideNonce, decideTs, validDecideReq.toMap()
            );
            assertEquals(OrderProtocol.CODE_OK, decideResp.get(M2mProtocol.FIELD_CODE),
                    "Valid AUTHORIZER decision with MFA + RSA signature must succeed.");
            assertEquals(OrderProtocol.STATUS_AUTHORIZED, store.findOrderById(orderId).get().getStatusCode(),
                    "Order status must transition to AUTHORIZED.");

            // 9. Second decision on already-decided order -> 400_BAD_REQUEST
            String secondNonce = UUID.randomUUID().toString();
            long secondTs = System.currentTimeMillis();
            OrderDecisionRequest secondDecideReq = buildSignedDecision(
                    orderId, stored.getFolio(), stored.getCanonicalOrderHash(),
                    OrderProtocol.DECISION_REJECTED, "Intento de doble dictamen",
                    VALID_STEP_UP_OTP, secondNonce, secondTs, authorizerKeys
            );
            Map<String, Object> secondResp = dispatcher.dispatch(
                    OrderProtocol.ACTION_ORDER_DECIDE, authorizerClaims, LOOPBACK,
                    secondNonce, secondTs, secondDecideReq.toMap()
            );
            assertEquals(OrderProtocol.CODE_BAD_REQUEST, secondResp.get(M2mProtocol.FIELD_CODE),
                    "Already-decided order cannot receive a second decision.");

            assertTrue(recordedAuditEvents.contains("ORDER_CREATED:SUCCESS"), "Audit hook recorded ORDER_CREATED.");
            assertTrue(recordedAuditEvents.contains("SIGNATURE_INVALID:ALERT"), "Audit hook recorded SIGNATURE_INVALID.");
            assertTrue(recordedAuditEvents.contains("SOD_VIOLATION:ALERT"), "Audit hook recorded SOD_VIOLATION.");
            assertTrue(recordedAuditEvents.contains("ORDER_AUTHORIZED:SUCCESS"), "Audit hook recorded ORDER_AUTHORIZED.");
        }
    }

    /**
     * End-to-end integration test exercising Day 4 ({@link CoreRouterHandler}, {@link CoreAuthService},
     * {@link MfaChallengeStore}, RSA-OAEP + AES-256-GCM hybrid frames) together with Day 5
     * ({@link OrderService}, {@link OrderActionDispatcher}).
     */
    private static void testEndToEndHybridAuthPlusOrderFlow() throws Exception {
        KeyPair coreKeys = RsaCryptoUtil.generateKeyPair();
        KeyPair opKeys = RsaCryptoUtil.generateKeyPair();
        KeyPair authKeys = RsaCryptoUtil.generateKeyPair();
        byte[] tokenSecret = AesGcmUtil.generateRandomKey();
        byte[] dataMasterKey = AesGcmUtil.generateRandomKey();

        String opSalt = PasswordHashUtil.generateSaltBase64();
        String opHash = PasswordHashUtil.hashPasswordBase64("OpSecret#2026".toCharArray(), opSalt);
        String authSalt = PasswordHashUtil.generateSaltBase64();
        String authHash = PasswordHashUtil.hashPasswordBase64("AuthSecret#2026".toCharArray(), authSalt);

        final Map<String, UserRepository.UserAuthRecord> usersByName = new HashMap<>();
        final Map<Integer, UserPublicKeyLookup.UserKeyInfo> keysById = new HashMap<>();

        String opPubB64 = Base64.getEncoder().encodeToString(opKeys.getPublic().getEncoded());
        String authPubB64 = Base64.getEncoder().encodeToString(authKeys.getPublic().getEncoded());

        usersByName.put("operator1", new UserRepository.UserAuthRecord(
                1, Username.of("operator1"), "Carlos", "Operador", "op@sv.local", true,
                RoleName.of(RoleName.OPERATOR), opHash, opSalt, opPubB64, null));
        usersByName.put("authorizer1", new UserRepository.UserAuthRecord(
                2, Username.of("authorizer1"), "Ana", "Autorizadora", "auth@sv.local", true,
                RoleName.of(RoleName.AUTHORIZER), authHash, authSalt, authPubB64, null));
        keysById.put(1, new UserPublicKeyLookup.UserKeyInfo(1, "operator1", RoleName.OPERATOR, opPubB64));
        keysById.put(2, new UserPublicKeyLookup.UserKeyInfo(2, "authorizer1", RoleName.AUTHORIZER, authPubB64));

        UserAuthStore userStore = new UserAuthStore() {
            @Override
            public Optional<UserRepository.UserAuthRecord> findByUsername(Username username) {
                return Optional.ofNullable(usersByName.get(username.value()));
            }
            @Override
            public void recordSuccessfulLogin(int userId) { }
            @Override
            public void lockUserUntil(int userId, Timestamp lockedUntil) { }
        };
        RevokedTokenStore revokedStore = new RevokedTokenStore() {
            @Override
            public boolean isTokenRevoked(String rawJti) { return false; }
            @Override
            public void revokeToken(TokenId jti, int userId, String reason, long expiresAtEpochSec) { }
        };

        final AtomicReference<String> lastOtp = new AtomicReference<>();
        MfaDeliveryService captureOtp = (username, email, otpChars, ttlSec) -> {
            char[] c = otpChars.consume();
            try {
                lastOtp.set(new String(c));
            } finally {
                Arrays.fill(c, '\0');
            }
        };

        InMemoryOrderStore orderStore = new InMemoryOrderStore();
        try (TokenManager tokenManager = new TokenManager(new ReadOnceBytes(tokenSecret));
             OrderService orderService = new OrderService(
                     orderStore,
                     userId -> Optional.ofNullable(keysById.get(userId)),
                     null,
                     new NonceReplayCache(),
                     new ReadOnceBytes(dataMasterKey),
                     AuditEventHook.NO_OP)) {
            // Re-wire with real CoreAuthService::verifyStepUpOtp
            CoreAuthService authService = new CoreAuthService.Builder()
                    .userStore(userStore)
                    .revokedTokenStore(revokedStore)
                    .tokenManager(tokenManager)
                    .mfaStore(new MfaChallengeStore())
                    .mfaDelivery(captureOtp)
                    .build();

            byte[] dataMasterKey2 = AesGcmUtil.generateRandomKey();
            try (OrderService integratedOrderService = new OrderService(
                    orderStore,
                    userId -> Optional.ofNullable(keysById.get(userId)),
                    authService::verifyStepUpOtp,
                    new NonceReplayCache(),
                    new ReadOnceBytes(dataMasterKey2),
                    AuditEventHook.NO_OP)) {
                AesGcmUtil.wipe(dataMasterKey2);
                CoreRouterHandler router = new CoreRouterHandler(
                        coreKeys.getPrivate(),
                        new NonceReplayCache(),
                        authService,
                        new OrderActionDispatcher(integratedOrderService)
                );

                // 1. Operator Login + MFA through hybrid CoreRouterHandler
                Map<String, Object> opLoginData = new LinkedHashMap<>();
                opLoginData.put("username", "operator1");
                opLoginData.put("passwordChars", "OpSecret#2026");
                Map<String, Object> opLoginResp = sendHybrid(
                        router, coreKeys, RbacPolicy.ACTION_AUTH_LOGIN, null,
                        UUID.randomUUID().toString(), System.currentTimeMillis(), opLoginData);
                assertEquals(OrderProtocol.CODE_OK, opLoginResp.get(M2mProtocol.FIELD_CODE), "Operator login ok.");
                @SuppressWarnings("unchecked")
                Map<String, Object> opLoginOut = (Map<String, Object>) opLoginResp.get(M2mProtocol.FIELD_DATA);
                String opChallenge = (String) opLoginOut.get("mfaChallengeId");

                Map<String, Object> opMfaData = new LinkedHashMap<>();
                opMfaData.put("mfaChallengeId", opChallenge);
                opMfaData.put("otpCode", lastOtp.get());
                Map<String, Object> opMfaResp = sendHybrid(
                        router, coreKeys, RbacPolicy.ACTION_AUTH_VERIFY_MFA, null,
                        UUID.randomUUID().toString(), System.currentTimeMillis(), opMfaData);
                assertEquals(OrderProtocol.CODE_OK, opMfaResp.get(M2mProtocol.FIELD_CODE), "Operator MFA ok.");
                @SuppressWarnings("unchecked")
                String opToken = (String) ((Map<String, Object>) opMfaResp.get(M2mProtocol.FIELD_DATA)).get("token");

                // 2. Operator sends signed ORDER_CREATE through hybrid CoreRouterHandler
                String createNonce = UUID.randomUUID().toString();
                long createTs = System.currentTimeMillis();
                OrderAttachmentDto pdf = buildAttachmentDto("factura_e2e.pdf", "application/pdf", SAMPLE_PDF_BYTES);
                OrderCreateRequest createReq = buildSignedOrderCreate(
                        "ORD-2026-E2E001", "8750.00", "Servicios Cloud MX",
                        "Renovacion anual de certificados", createNonce, createTs,
                        Collections.singletonList(pdf), opKeys);
                Map<String, Object> createResp = sendHybrid(
                        router, coreKeys, OrderProtocol.ACTION_ORDER_CREATE, opToken,
                        createNonce, createTs, createReq.toMap());
                assertEquals(OrderProtocol.CODE_OK, createResp.get(M2mProtocol.FIELD_CODE),
                        "Hybrid ORDER_CREATE via CoreRouterHandler must succeed.");
                @SuppressWarnings("unchecked")
                Map<String, Object> createdData = (Map<String, Object>) createResp.get(M2mProtocol.FIELD_DATA);
                long orderId = ((Number) createdData.get(OrderProtocol.FIELD_ORDER_ID)).longValue();
                String canonicalHash = (String) createdData.get(OrderProtocol.FIELD_CANONICAL_HASH);

                // 3. Authorizer Login + MFA through hybrid CoreRouterHandler
                Map<String, Object> auLoginData = new LinkedHashMap<>();
                auLoginData.put("username", "authorizer1");
                auLoginData.put("passwordChars", "AuthSecret#2026");
                Map<String, Object> auLoginResp = sendHybrid(
                        router, coreKeys, RbacPolicy.ACTION_AUTH_LOGIN, null,
                        UUID.randomUUID().toString(), System.currentTimeMillis(), auLoginData);
                @SuppressWarnings("unchecked")
                String auChallenge = (String) ((Map<String, Object>) auLoginResp.get(M2mProtocol.FIELD_DATA))
                        .get("mfaChallengeId");
                Map<String, Object> auMfaData = new LinkedHashMap<>();
                auMfaData.put("mfaChallengeId", auChallenge);
                auMfaData.put("otpCode", lastOtp.get());
                Map<String, Object> auMfaResp = sendHybrid(
                        router, coreKeys, RbacPolicy.ACTION_AUTH_VERIFY_MFA, null,
                        UUID.randomUUID().toString(), System.currentTimeMillis(), auMfaData);
                @SuppressWarnings("unchecked")
                String auToken = (String) ((Map<String, Object>) auMfaResp.get(M2mProtocol.FIELD_DATA)).get("token");

                // 4. Authorizer requests Step-Up MFA and sends signed ORDER_DECIDE through CoreRouterHandler
                authService.issueStepUpChallenge(2, "authorizer1", RoleName.AUTHORIZER, "auth@sv.local");
                String stepUpOtp = lastOtp.get();
                String decideNonce = UUID.randomUUID().toString();
                long decideTs = System.currentTimeMillis();
                OrderDecisionRequest decideReq = buildSignedDecision(
                        orderId, "ORD-2026-E2E001", canonicalHash,
                        OrderProtocol.DECISION_APPROVED, "Aprobacion integrada E2E",
                        stepUpOtp, decideNonce, decideTs, authKeys);
                Map<String, Object> decideResp = sendHybrid(
                        router, coreKeys, OrderProtocol.ACTION_ORDER_DECIDE, auToken,
                        decideNonce, decideTs, decideReq.toMap());
                assertEquals(OrderProtocol.CODE_OK, decideResp.get(M2mProtocol.FIELD_CODE),
                        "Hybrid ORDER_DECIDE with real Step-Up MFA + RSA signature must succeed.");
                assertEquals(OrderProtocol.STATUS_AUTHORIZED, orderStore.findOrderById(orderId).get().getStatusCode(),
                        "E2E order status must be AUTHORIZED.");
            }
        } finally {
            AesGcmUtil.wipe(tokenSecret);
            AesGcmUtil.wipe(dataMasterKey);
        }
    }

    private static Map<String, Object> sendHybrid(
            CoreRouterHandler router,
            KeyPair coreKeys,
            String action,
            String token,
            String nonce,
            long timestampMs,
            Map<String, Object> data) throws Exception {
        Map<String, Object> inner = new LinkedHashMap<>();
        inner.put(M2mProtocol.FIELD_ACTION, action);
        inner.put("token", token);
        inner.put(M2mProtocol.FIELD_TIMESTAMP_MS, timestampMs);
        inner.put("nonce", nonce);
        inner.put(M2mProtocol.FIELD_DATA, data);

        byte[] aesKey = AesGcmUtil.generateRandomKey();
        byte[] iv = AesGcmUtil.generateRandomIv();
        try {
            byte[] ct = AesGcmUtil.encrypt(aesKey, iv, MiniJson.toJson(inner).getBytes(StandardCharsets.UTF_8));
            byte[] encKey = RsaCryptoUtil.encryptOaep(coreKeys.getPublic(), aesKey);

            Map<String, Object> outer = new LinkedHashMap<>();
            outer.put("protocolVersion", "1.0");
            outer.put("encryptedAesKey", Base64.getEncoder().encodeToString(encKey));
            outer.put("iv", Base64.getEncoder().encodeToString(iv));
            outer.put("ciphertext", Base64.getEncoder().encodeToString(ct));

            byte[] respBytes = router.handle(LOOPBACK, MiniJson.toJson(outer).getBytes(StandardCharsets.UTF_8));
            Map<String, Object> outerResp = MiniJson.parseObject(new String(respBytes, StandardCharsets.UTF_8));
            byte[] respIv = Base64.getDecoder().decode(MiniJson.requireString(outerResp, "iv"));
            byte[] respCt = Base64.getDecoder().decode(MiniJson.requireString(outerResp, "ciphertext"));
            byte[] respPlain = AesGcmUtil.decrypt(aesKey, respIv, respCt);
            return MiniJson.parseObject(new String(respPlain, StandardCharsets.UTF_8));
        } finally {
            AesGcmUtil.wipe(aesKey);
        }
    }

    private static OrderAttachmentDto buildAttachmentDto(String name, String mime, byte[] content)
            throws CryptoException {
        return new OrderAttachmentDto(
                name,
                mime,
                Base64.getEncoder().encodeToString(content),
                OrderCanonicalUtil.sha256Hex(content)
        );
    }

    private static OrderCreateRequest buildSignedOrderCreate(
            String folio,
            String amount,
            String beneficiary,
            String description,
            String nonce,
            long timestampMs,
            List<OrderAttachmentDto> files,
            KeyPair signerKeys) throws CryptoException {
        List<String> hashes = new ArrayList<>(files.size());
        for (OrderAttachmentDto f : files) {
            hashes.add(f.getSha256());
        }
        String canonical = OrderCanonicalUtil.buildOrderCreateCanonical(
                folio, amount, beneficiary, description, nonce, timestampMs, hashes
        );
        String canonicalHash = OrderCanonicalUtil.sha256Hex(canonical);
        byte[] sig = RsaCryptoUtil.signSha256WithRsa(
                signerKeys.getPrivate(), canonical.getBytes(StandardCharsets.UTF_8)
        );
        return new OrderCreateRequest(
                folio, amount, beneficiary, description, files, canonicalHash,
                Base64.getEncoder().encodeToString(sig)
        );
    }

    private static OrderDecisionRequest buildSignedDecision(
            long orderId,
            String folio,
            String canonicalOrderHash,
            String decision,
            String comment,
            String otpCode,
            String nonce,
            long timestampMs,
            KeyPair authorizerKeys) throws CryptoException {
        String canonical = OrderCanonicalUtil.buildOrderDecisionCanonical(
                orderId, folio, canonicalOrderHash, decision, comment, nonce, timestampMs
        );
        byte[] sig = RsaCryptoUtil.signSha256WithRsa(
                authorizerKeys.getPrivate(), canonical.getBytes(StandardCharsets.UTF_8)
        );
        return new OrderDecisionRequest(
                orderId, decision, comment, otpCode, Base64.getEncoder().encodeToString(sig)
        );
    }

    private static Map<String, Object> singletonMap(String key, Object value) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put(key, value);
        return map;
    }

    private static void assertTrue(boolean condition, String msg) {
        if (!condition) {
            throw new AssertionError("Assertion failed: " + msg);
        }
    }

    private static void assertEquals(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(msg + " | expected=" + expected + ", actual=" + actual);
        }
    }

    /**
     * In-memory OrderStore double mirroring the relational constraints of {@code sql/01_schema.sql}.
     */
    private static final class InMemoryOrderStore implements OrderStore {

        private final AtomicLong idSeq = new AtomicLong(1L);
        private final Map<Long, StoredOrder> orders = new LinkedHashMap<>();

        @Override
        public List<AllowedFileType> loadAllowedFileTypes() {
            return FileTypeRepository.defaultAllowlist();
        }

        @Override
        public long insertOrderWithFiles(NewOrderRecord order, List<NewOrderFileRecord> files) {
            long id = idSeq.getAndIncrement();
            List<StoredOrderFile> storedFiles = new ArrayList<>(files.size());
            long fileId = 1L;
            for (NewOrderFileRecord f : files) {
                storedFiles.add(new StoredOrderFile(
                        fileId++, f.getFileIndex(), f.getFileTypeId(), f.getMimeType(),
                        f.getEncryptedFilename(), f.getSizeBytes(), f.getSha256Hash(), f.getEncryptedContent()
                ));
            }
            orders.put(id, new StoredOrder(
                    id,
                    order.getFolio(),
                    order.getRequesterId(),
                    "operator1",
                    OrderProtocol.STATUS_PENDING,
                    order.getEncryptedAmount(),
                    order.getEncryptedBeneficiary(),
                    order.getEncryptedDescription(),
                    order.getRequestNonce(),
                    order.getRequestTimestampMs(),
                    order.getCanonicalOrderHash(),
                    order.getRequesterSignature(),
                    System.currentTimeMillis(),
                    storedFiles,
                    null
            ));
            return id;
        }

        @Override
        public List<StoredOrder> findPendingOrders(int limit, int offset) {
            List<StoredOrder> pending = new ArrayList<>();
            for (StoredOrder o : orders.values()) {
                if (OrderProtocol.STATUS_PENDING.equals(o.getStatusCode())) {
                    pending.add(o);
                }
            }
            if (offset >= pending.size()) {
                return Collections.emptyList();
            }
            return pending.subList(offset, Math.min(pending.size(), offset + limit));
        }

        @Override
        public Optional<StoredOrder> findOrderById(long orderId) {
            return Optional.ofNullable(orders.get(orderId));
        }

        @Override
        public void recordDecisionAndUpdateStatus(NewOrderDecisionRecord decision) {
            StoredOrder existing = orders.get(decision.getOrderId());
            StoredOrderDecision storedDec = new StoredOrderDecision(
                    decision.getAuthorizerId(),
                    decision.getEncryptedComment(),
                    decision.getDecisionNonce(),
                    decision.getDecisionTimestampMs(),
                    decision.getAuthorizerSignature(),
                    System.currentTimeMillis()
            );
            orders.put(existing.getOrderId(), new StoredOrder(
                    existing.getOrderId(),
                    existing.getFolio(),
                    existing.getRequesterId(),
                    existing.getRequesterUsername(),
                    decision.getTargetOrderStatusCode(),
                    existing.getEncryptedAmount(),
                    existing.getEncryptedBeneficiary(),
                    existing.getEncryptedDescription(),
                    existing.getRequestNonce(),
                    existing.getRequestTimestampMs(),
                    existing.getCanonicalOrderHash(),
                    existing.getRequesterSignature(),
                    existing.getCreatedAtMs(),
                    existing.getFiles(),
                    storedDec
            ));
        }
    }
}
