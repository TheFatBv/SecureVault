package securevault.client.controlador;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.ResourceBundle;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javafx.collections.FXCollections;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import securevault.client.config.ClientConfig;
import securevault.client.net.ClientResponse;
import securevault.client.net.HybridTransportClient;
import securevault.common.crypto.OrderCanonicalUtil;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.net.AuditProtocol;
import securevault.common.net.FrameCodec;
import securevault.common.net.M2mProtocol;
import securevault.common.net.M2mRequest;
import securevault.common.net.OrderAttachmentDto;
import securevault.common.net.OrderCreateRequest;
import securevault.common.net.OrderProtocol;

/**
 * Controlled pentesting controller modeled after {@code EjemploJWTFX.controladores.ClienteMalisiosoController}.
 * Supports Proof 3 scenarios 3A–3E against a live SecureVault deployment without storing hardcoded tokens
 * or credentials in source code.
 */
public class ClienteMaliciosoController implements Initializable {

    public static final String SCENARIO_3A = "3A — Token manipulado (escalamiento OPERATOR → AUDITOR)";
    public static final String SCENARIO_3B = "3B — Token alg: \"none\" (downgrade JWT)";
    public static final String SCENARIO_3C = "3C — Firma digital SHA256withRSA alterada (1 bit flip)";
    public static final String SCENARIO_3D = "3D — Bypass de Proxy / trama M2M sin HMAC directo al Core";
    public static final String SCENARIO_3E = "3E — Replay Attack (nonce y timestamp repetidos)";

    private static final String DEFAULT_HOST = "127.0.0.1";
    private static final String DEFAULT_PROXY_PORT = "8443";
    private static final String DEFAULT_CORE_PORT = "9090";
    private static final String ALG_NONE_HEADER = "{\"alg\":\"none\",\"typ\":\"JWT\"}";
    private static final Pattern ROLE_ESCALATION_PATTERN =
            Pattern.compile("(\"role\"\\s*:\\s*\")(OPERATOR|AUTHORIZER)(\")");
    private static final Pattern AUDITOR_ESCALATION_PATTERN =
            Pattern.compile("(\"role\"\\s*:\\s*\")AUDITOR(\")");
    private static final String SAMPLE_PDF_TEXT = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF";
    private static final int DIRECT_CONNECT_TIMEOUT_MS = 5_000;
    private static final int DIRECT_SO_TIMEOUT_MS = 5_000;
    private static final char WIPE_CHAR = '\0';

    @FXML
    private ComboBox<String> cbEscenario;
    @FXML
    private TextField tf_targetHost;
    @FXML
    private TextField tf_targetPort;
    @FXML
    private TextField tf_ingresarToken;
    @FXML
    private TextField tf_firmaOpcional;
    @FXML
    private Button btnEjecutar;
    @FXML
    private TextArea ta_resultadoAtaque;

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        cbEscenario.setItems(FXCollections.observableArrayList(
                SCENARIO_3A, SCENARIO_3B, SCENARIO_3C, SCENARIO_3D, SCENARIO_3E
        ));
        cbEscenario.getSelectionModel().selectFirst();
        tf_targetHost.setText(DEFAULT_HOST);
        tf_targetPort.setText(DEFAULT_PROXY_PORT);
        cbEscenario.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, newVal) -> {
            if (SCENARIO_3D.equals(newVal)) {
                tf_targetPort.setText(DEFAULT_CORE_PORT);
            } else if (SCENARIO_3D.equals(oldVal)) {
                tf_targetPort.setText(DEFAULT_PROXY_PORT);
            }
        });
    }

    @FXML
    private void btn_realizarAtaque(ActionEvent event) {
        final String scenario = cbEscenario.getSelectionModel().getSelectedItem();
        final String host = safeTrim(tf_targetHost.getText(), DEFAULT_HOST);
        final String portText = safeTrim(tf_targetPort.getText(),
                SCENARIO_3D.equals(scenario) ? DEFAULT_CORE_PORT : DEFAULT_PROXY_PORT);
        final String token = safeTrim(tf_ingresarToken.getText(), "");
        final String optionalSig = safeTrim(tf_firmaOpcional.getText(), "");

        if (scenario == null) {
            ta_resultadoAtaque.setText("Error: Selecciona un escenario de ataque.");
            return;
        }
        final int port;
        try {
            port = Integer.parseInt(portText);
            if (port < 1 || port > 65535) {
                throw new NumberFormatException("range");
            }
        } catch (NumberFormatException ex) {
            ta_resultadoAtaque.setText("Error: Puerto inválido (" + portText + ").");
            return;
        }
        if (!SCENARIO_3D.equals(scenario) && token.isEmpty()) {
            ta_resultadoAtaque.setText(
                    "Error: Debes ingresar un token vigente obtenido en sesión para este escenario.");
            return;
        }

        btnEjecutar.setDisable(true);
        ta_resultadoAtaque.setText("Ejecutando escenario: " + scenario + " ...");

        Task<String> attackTask = new Task<String>() {
            @Override
            protected String call() throws Exception {
                return executeScenario(scenario, host, port, token, optionalSig);
            }
        };
        attackTask.setOnSucceeded(ev -> {
            btnEjecutar.setDisable(false);
            ta_resultadoAtaque.setText(attackTask.getValue());
        });
        attackTask.setOnFailed(ev -> {
            btnEjecutar.setDisable(false);
            Throwable ex = attackTask.getException();
            ta_resultadoAtaque.setText("ERROR ejecutando prueba: "
                    + (ex == null ? "desconocido" : ex.getClass().getSimpleName() + ": " + ex.getMessage()));
        });
        Thread worker = new Thread(attackTask, "sv-pentest-worker");
        worker.setDaemon(true);
        worker.start();
    }

    private static String executeScenario(
            String scenario, String host, int port, String token, String optionalSig) throws Exception {
        if (SCENARIO_3D.equals(scenario)) {
            return simularBypassProxySinHmac(host, port);
        }

        ClientConfig baseEnv = ClientConfig.fromEnv();
        ClientConfig.Builder builder = new ClientConfig.Builder(baseEnv.getCorePublicKey())
                .proxyHost(host)
                .proxyPort(port)
                .soTimeoutMs(baseEnv.getSoTimeoutMs());
        if (baseEnv.isTlsEnabled()) {
            builder.tls(baseEnv.getTrustStorePath(), baseEnv.getTrustStorePassword());
        }
        HybridTransportClient transport = new HybridTransportClient(builder.build());

        if (SCENARIO_3A.equals(scenario)) {
            String forgedToken = simularataquePrivilegios(token);
            ClientResponse resp = sendWithToken(transport, AuditProtocol.ACTION_AUDIT_GET_LOGS,
                    forgedToken, System.currentTimeMillis(), UUID.randomUUID().toString(),
                    Collections.<String, Object>emptyMap());
            return formatResponse("3A — Escalamiento de privilegios (OPERATOR → AUDITOR)",
                    "Token manipulado enviado a AUDIT_GET_LOGS (esperado: 401_UNAUTHORIZED).", resp);
        }
        if (SCENARIO_3B.equals(scenario)) {
            String algNoneToken = simularAtaqueAlgNone(token);
            ClientResponse resp = sendWithToken(transport, AuditProtocol.ACTION_AUDIT_GET_LOGS,
                    algNoneToken, System.currentTimeMillis(), UUID.randomUUID().toString(),
                    Collections.<String, Object>emptyMap());
            return formatResponse("3B — Downgrade JWT alg:\"none\"",
                    "Token sin firma alg:\"none\" enviado a AUDIT_GET_LOGS (esperado: 401_UNAUTHORIZED).", resp);
        }
        if (SCENARIO_3C.equals(scenario)) {
            return simularAtaqueFirmaAlterada(transport, token, optionalSig);
        }
        if (SCENARIO_3E.equals(scenario)) {
            return simularReplayAttack(transport, token);
        }
        throw new IllegalArgumentException("Escenario desconocido: " + scenario);
    }

    /**
     * Equivalent to {@code ClienteCajeroApp.simularataquePrivilegios()} in {@code EjemploJWTFX}:
     * decodes JWT payload, escalates role claim to {@code AUDITOR}, and preserves original signature.
     */
    public static String simularataquePrivilegios(String tokenOriginal) {
        String[] parts = splitJwtParts(tokenOriginal);
        String payloadJson = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
        String tampered;
        Matcher roleMatcher = ROLE_ESCALATION_PATTERN.matcher(payloadJson);
        if (roleMatcher.find()) {
            tampered = roleMatcher.replaceFirst("$1AUDITOR$3");
        } else {
            Matcher auditorMatcher = AUDITOR_ESCALATION_PATTERN.matcher(payloadJson);
            if (auditorMatcher.find()) {
                tampered = auditorMatcher.replaceFirst("$1SUPERADMIN$2");
            } else if (payloadJson.contains("OPERATOR")) {
                tampered = payloadJson.replace("OPERATOR", "AUDITOR");
            } else if (payloadJson.contains("AUTHORIZER")) {
                tampered = payloadJson.replace("AUTHORIZER", "AUDITOR");
            } else {
                tampered = payloadJson.replace("AUDITOR", "SUPERADMIN");
            }
        }
        String forgedPayloadB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(tampered.getBytes(StandardCharsets.UTF_8));
        return parts[0] + "." + forgedPayloadB64 + "." + parts[2];
    }

    /**
     * Forges an unsigned {@code alg:"none"} JWT downgrade token.
     */
    public static String simularAtaqueAlgNone(String tokenOriginal) {
        String[] parts = splitJwtParts(tokenOriginal);
        String noneHeaderB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(ALG_NONE_HEADER.getBytes(StandardCharsets.UTF_8));
        return noneHeaderB64 + "." + parts[1] + ".";
    }

    /**
     * Flips 1 bit in a {@code SHA256withRSA} order signature and sends {@code ORDER_CREATE}.
     */
    public static String simularAtaqueFirmaAlterada(
            HybridTransportClient transport, String token, String optionalSigBase64) throws Exception {
        String nonce = UUID.randomUUID().toString();
        long timestampMs = System.currentTimeMillis();
        byte[] pdfBytes = SAMPLE_PDF_TEXT.getBytes(StandardCharsets.UTF_8);
        String folio = "ORD-2026-PT" + (Math.abs(nonce.hashCode()) % 9000 + 1000);

        OrderAttachmentDto pdf = new OrderAttachmentDto(
                "respaldo_pentest.pdf",
                "application/pdf",
                Base64.getEncoder().encodeToString(pdfBytes),
                OrderCanonicalUtil.sha256Hex(pdfBytes)
        );
        String canonical = OrderCanonicalUtil.buildOrderCreateCanonical(
                folio,
                "19500.00",
                "Beneficiario Pentest SA",
                "Prueba controlada 3C firma alterada 1 bit",
                nonce,
                timestampMs,
                Collections.singletonList(pdf.getSha256())
        );
        String canonicalHash = OrderCanonicalUtil.sha256Hex(canonical);

        byte[] sigBytes;
        if (optionalSigBase64 != null && !optionalSigBase64.trim().isEmpty()) {
            sigBytes = Base64.getDecoder().decode(optionalSigBase64.trim());
        } else {
            KeyPair throwaway = RsaCryptoUtil.generateKeyPair();
            sigBytes = RsaCryptoUtil.signSha256WithRsa(
                    throwaway.getPrivate(), canonical.getBytes(StandardCharsets.UTF_8));
        }
        if (sigBytes.length == 0) {
            throw new IllegalArgumentException("La firma Base64 decodificada está vacía.");
        }
        sigBytes[0] ^= (byte) 0x01;

        OrderCreateRequest req = new OrderCreateRequest(
                folio,
                "19500.00",
                "Beneficiario Pentest SA",
                "Prueba controlada 3C firma alterada 1 bit",
                Collections.singletonList(pdf),
                canonicalHash,
                Base64.getEncoder().encodeToString(sigBytes)
        );
        ClientResponse resp = sendWithToken(transport, OrderProtocol.ACTION_ORDER_CREATE,
                token, timestampMs, nonce, req.toMap());
        return formatResponse("3C — Firma digital SHA256withRSA alterada (1 bit flip)",
                "Se invirtió 1 bit (XOR 0x01) en la firma de ORDER_CREATE folio=" + folio
                + " (esperado: 403_INVALID_SIGNATURE para OPERATOR o 403_FORBIDDEN para otro rol).", resp);
    }

    /**
     * Connects directly to SecureVault-Server bypassing Proxy/WAF with a forged M2M HMAC frame
     * (inspired by {@code JavaSocketServidor}).
     */
    public static String simularBypassProxySinHmac(String coreHost, int corePort) {
        String fakeFrameB64 = Base64.getEncoder().encodeToString(
                "{\"protocolVersion\":\"1.0\"}".getBytes(StandardCharsets.UTF_8));
        M2mRequest forged = new M2mRequest(
                "unauthorized-direct-client",
                System.currentTimeMillis(),
                UUID.randomUUID().toString(),
                DEFAULT_HOST,
                fakeFrameB64,
                "INVALID_HMAC_BYPASS_ATTEMPT"
        );
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(coreHost, corePort), DIRECT_CONNECT_TIMEOUT_MS);
            socket.setSoTimeout(DIRECT_SO_TIMEOUT_MS);
            FrameCodec.writeFrame(socket.getOutputStream(),
                    forged.toUtf8Bytes(), FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
            byte[] response = FrameCodec.readFrame(
                    socket.getInputStream(), FrameCodec.DEFAULT_MAX_M2M_FRAME_BYTES);
            if (response == null) {
                return "[3D — BLOQUEADO] El Core cerró inmediatamente el socket (EOF) sin procesar "
                        + "la trama M2M sin HMAC válido desde bypass directo a " + coreHost + ":" + corePort + ".";
            }
            return "[3D — RESPUESTA INESPERADA] El Core devolvió bytes: "
                    + new String(response, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            return "[3D — BLOQUEADO] Conexión rechazada/cerrada por el Core (" + coreHost + ":" + corePort
                    + "): " + ex.getClass().getSimpleName() + " — " + ex.getMessage();
        }
    }

    /**
     * Replays an identical {@code (nonce, timestampMs)} request twice over {@link HybridTransportClient}.
     */
    public static String simularReplayAttack(HybridTransportClient transport, String token) throws Exception {
        String sharedNonce = UUID.randomUUID().toString();
        long sharedTimestampMs = System.currentTimeMillis();

        ClientResponse first = sendWithToken(transport, AuditProtocol.ACTION_AUDIT_GET_LOGS,
                token, sharedTimestampMs, sharedNonce, Collections.<String, Object>emptyMap());
        ClientResponse second = sendWithToken(transport, AuditProtocol.ACTION_AUDIT_GET_LOGS,
                token, sharedTimestampMs, sharedNonce, Collections.<String, Object>emptyMap());

        return "=== 3E — Replay Attack (nonce=" + sharedNonce + ", ts=" + sharedTimestampMs + ") ===\n"
                + "Intento 1 -> status=" + first.getStatus() + " | code=" + first.getCode()
                + " | message=" + first.getMessage() + "\n"
                + "Intento 2 (REPLAY exacto) -> status=" + second.getStatus() + " | code=" + second.getCode()
                + " | message=" + second.getMessage() + "\n"
                + "Esperado en Intento 2: 409_REPLAY_DETECTED.";
    }

    private static ClientResponse sendWithToken(
            HybridTransportClient transport,
            String action,
            String token,
            long timestampMs,
            String nonce,
            java.util.Map<String, Object> data) throws Exception {
        char[] tokenChars = token == null ? null : token.toCharArray();
        try {
            return transport.sendStructured(action, tokenChars, timestampMs, nonce, data);
        } finally {
            if (tokenChars != null) {
                Arrays.fill(tokenChars, WIPE_CHAR);
            }
        }
    }

    private static String[] splitJwtParts(String token) {
        if (token == null || token.trim().isEmpty()) {
            throw new IllegalArgumentException("El token está vacío.");
        }
        String[] parts = token.trim().split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty()) {
            throw new IllegalArgumentException("Formato JWT inválido: se esperaban 3 segmentos separados por '.'.");
        }
        return parts;
    }

    private static String formatResponse(String title, String detail, ClientResponse resp) {
        return "=== " + title + " ===\n"
                + detail + "\n"
                + "Respuesta del servidor:\n"
                + "  status:  " + resp.getStatus() + "\n"
                + "  code:    " + resp.getCode() + "\n"
                + "  message: " + resp.getMessage();
    }

    private static String safeTrim(String value, String fallback) {
        if (value == null) {
            return fallback;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? fallback : trimmed;
    }
}
