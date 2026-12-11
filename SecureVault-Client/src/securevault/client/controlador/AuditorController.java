package securevault.client.controlador;

import java.net.URL;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import securevault.client.net.AuditGateway;
import securevault.client.net.ClientResponse;
import securevault.common.net.AuditProtocol;

/**
 * JavaFX FXML controller for the Security Officer / Auditor view.
 * Displays the append-only {@code security_audit_log} table and executes automated
 * SHA-256 hash-chain verification ({@code AUDIT_VERIFY_CHAIN}) with visible tampering alerts.
 */
public class AuditorController implements Initializable {

    private static final DateTimeFormatter TS_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());
    private static final int HASH_PREVIEW_LEN = 16;

    private static final String BANNER_OK =
            "-fx-padding: 12 16 12 16; -fx-background-color: #d4efdf; -fx-text-fill: #145a32; -fx-font-size: 13px; -fx-font-weight: bold; -fx-border-color: #1e8449;";
    private static final String BANNER_TAMPER =
            "-fx-padding: 12 16 12 16; -fx-background-color: #fadbd8; -fx-text-fill: #922b21; -fx-font-size: 13px; -fx-font-weight: bold; -fx-border-color: #c0392b; -fx-border-width: 2;";
    private static final String STYLE_INFO = "-fx-font-size: 12px; -fx-text-fill: #2c3e50;";
    private static final String STYLE_ERR = "-fx-font-size: 12px; -fx-text-fill: #c0392b; -fx-font-weight: bold;";

    @FXML
    private Label lblSession;
    @FXML
    private Label lblAuditBanner;
    @FXML
    private TableView<AuditRow> tblAuditLogs;
    @FXML
    private TableColumn<AuditRow, String> colEventId;
    @FXML
    private TableColumn<AuditRow, String> colTimestamp;
    @FXML
    private TableColumn<AuditRow, String> colUser;
    @FXML
    private TableColumn<AuditRow, String> colEventType;
    @FXML
    private TableColumn<AuditRow, String> colSeverity;
    @FXML
    private TableColumn<AuditRow, String> colResult;
    @FXML
    private TableColumn<AuditRow, String> colIp;
    @FXML
    private TableColumn<AuditRow, String> colDetails;
    @FXML
    private TableColumn<AuditRow, String> colHash;
    @FXML
    private Button btnRefresh;
    @FXML
    private Button btnVerifyChain;
    @FXML
    private Button btnLogout;
    @FXML
    private Label lblStatus;

    private final ObservableList<AuditRow> rows = FXCollections.observableArrayList();
    private AuditGateway gateway;
    private Runnable onLogoutAction;

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        colEventId.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().eventId));
        colTimestamp.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().timestamp));
        colUser.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().username));
        colEventType.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().eventType));
        colSeverity.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().severity));
        colResult.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().result));
        colIp.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().sourceIp));
        colDetails.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().details));
        colHash.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().hashPreview));
        tblAuditLogs.setItems(rows);
    }

    public void configureSession(String username, AuditGateway auditGateway, Runnable logoutCallback) {
        this.gateway = auditGateway;
        this.onLogoutAction = logoutCallback;
        lblSession.setText("Usuario: " + username + " | Rol: AUDITOR");
        loadLogs();
    }

    @FXML
    private void handleRefresh(ActionEvent event) {
        loadLogs();
    }

    @FXML
    private void handleVerifyChain(ActionEvent event) {
        if (gateway == null) {
            return;
        }
        setBusy(true);
        setStatus("Ejecutando auditoría criptográfica SHA-256 sobre toda la bitácora...", STYLE_INFO);

        Task<ClientResponse> task = new Task<ClientResponse>() {
            @Override
            protected ClientResponse call() throws Exception {
                return gateway.verifyAuditChain();
            }
        };
        task.setOnSucceeded(ev -> {
            setBusy(false);
            ClientResponse resp = task.getValue();
            if (resp == null || !resp.isSuccess()) {
                setStatus("Error ejecutando auditoría: " + (resp == null ? "Sin respuesta" : resp.getMessage()),
                        STYLE_ERR);
                return;
            }
            Map<String, Object> d = resp.getData();
            boolean valid = Boolean.TRUE.equals(d.get(AuditProtocol.FIELD_CHAIN_VALID));
            long checked = d.get(AuditProtocol.FIELD_TOTAL_CHECKED) instanceof Number
                    ? ((Number) d.get(AuditProtocol.FIELD_TOTAL_CHECKED)).longValue() : 0L;
            Object tamperedId = d.get(AuditProtocol.FIELD_TAMPERED_EVENT_ID);
            String reason = String.valueOf(d.get(AuditProtocol.FIELD_REASON));

            if (valid) {
                lblAuditBanner.setText("CADENA SHA-256 ÍNTEGRA — " + checked + " registros verificados. " + reason);
                lblAuditBanner.setStyle(BANNER_OK);
                setStatus("Auditoría completada sin alteraciones.", STYLE_INFO);
            } else {
                String alertMsg = "ALERTA DE TAMPERING DETECTADO (event_id=" + tamperedId + "): " + reason;
                lblAuditBanner.setText(alertMsg);
                lblAuditBanner.setStyle(BANNER_TAMPER);
                setStatus(alertMsg, STYLE_ERR);

                Alert alert = new Alert(Alert.AlertType.ERROR);
                alert.setTitle("Alerta Crítica de Seguridad — Tampering Detectado");
                alert.setHeaderText("Ruptura en la cadena criptográfica SHA-256");
                alert.setContentText(alertMsg);
                alert.showAndWait();
            }
            loadLogs();
        });
        task.setOnFailed(ev -> {
            setBusy(false);
            setStatus("Error de conexión al verificar cadena: " + task.getException().getMessage(), STYLE_ERR);
        });
        Thread t = new Thread(task, "sv-audit-verify");
        t.setDaemon(true);
        t.start();
    }

    @FXML
    private void handleLogout(ActionEvent event) {
        if (onLogoutAction != null) {
            onLogoutAction.run();
        }
    }

    private void loadLogs() {
        if (gateway == null) {
            return;
        }
        setBusy(true);
        setStatus("Consultando registros forenses de bitacora_seguridad...", STYLE_INFO);

        Task<ClientResponse> task = new Task<ClientResponse>() {
            @Override
            protected ClientResponse call() throws Exception {
                return gateway.getAuditLogs(AuditProtocol.DEFAULT_LIMIT, AuditProtocol.DEFAULT_OFFSET);
            }
        };
        task.setOnSucceeded(ev -> {
            setBusy(false);
            ClientResponse resp = task.getValue();
            if (resp == null || !resp.isSuccess()) {
                setStatus("Error cargando bitácora: " + (resp == null ? "Sin respuesta" : resp.getMessage()),
                        STYLE_ERR);
                return;
            }
            rows.clear();
            Object rawEvents = resp.getData().get(AuditProtocol.FIELD_EVENTS);
            if (rawEvents instanceof List) {
                for (Object item : (List<?>) rawEvents) {
                    if (item instanceof Map) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> m = (Map<String, Object>) item;
                        long tsMs = m.get(AuditProtocol.FIELD_TIMESTAMP_MS) instanceof Number
                                ? ((Number) m.get(AuditProtocol.FIELD_TIMESTAMP_MS)).longValue() : 0L;
                        String fullHash = String.valueOf(m.get(AuditProtocol.FIELD_CURRENT_HASH));
                        String shortHash = fullHash.length() > HASH_PREVIEW_LEN
                                ? fullHash.substring(0, HASH_PREVIEW_LEN) + "..." : fullHash;
                        rows.add(new AuditRow(
                                String.valueOf(m.get(AuditProtocol.FIELD_EVENT_ID)),
                                TS_FMT.format(Instant.ofEpochMilli(tsMs)),
                                String.valueOf(m.get(AuditProtocol.FIELD_USERNAME)),
                                String.valueOf(m.get(AuditProtocol.FIELD_EVENT_TYPE_CODE)),
                                String.valueOf(m.get(AuditProtocol.FIELD_SEVERITY)),
                                String.valueOf(m.get(AuditProtocol.FIELD_RESULT)),
                                String.valueOf(m.get(AuditProtocol.FIELD_SOURCE_IP)),
                                String.valueOf(m.get(AuditProtocol.FIELD_DETAILS)),
                                shortHash
                        ));
                    }
                }
            }
            setStatus("Registros cargados: " + rows.size(), STYLE_INFO);
        });
        task.setOnFailed(ev -> {
            setBusy(false);
            setStatus("Error de red cargando bitácora: " + task.getException().getMessage(), STYLE_ERR);
        });
        Thread t = new Thread(task, "sv-audit-load");
        t.setDaemon(true);
        t.start();
    }

    private void setBusy(boolean busy) {
        btnRefresh.setDisable(busy);
        btnVerifyChain.setDisable(busy);
        btnLogout.setDisable(busy);
    }

    private void setStatus(String msg, String style) {
        lblStatus.setText(msg);
        lblStatus.setStyle(style);
    }

    public static final class AuditRow {
        final String eventId;
        final String timestamp;
        final String username;
        final String eventType;
        final String severity;
        final String result;
        final String sourceIp;
        final String details;
        final String hashPreview;

        AuditRow(
                String eventId,
                String timestamp,
                String username,
                String eventType,
                String severity,
                String result,
                String sourceIp,
                String details,
                String hashPreview) {
            this.eventId = eventId;
            this.timestamp = timestamp;
            this.username = username;
            this.eventType = eventType;
            this.severity = severity;
            this.result = result;
            this.sourceIp = sourceIp;
            this.details = details;
            this.hashPreview = hashPreview;
        }
    }
}
