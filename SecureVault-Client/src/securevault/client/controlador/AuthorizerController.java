package securevault.client.controlador;

import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.UUID;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.fxml.Initializable;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import securevault.client.net.AuthorizerOrderGateway;
import securevault.client.net.ClientResponse;
import securevault.client.security.LocalPrivateKeySigner;
import securevault.common.crypto.OrderCanonicalUtil;
import securevault.common.net.OrderDecisionRequest;
import securevault.common.net.OrderProtocol;
import securevault.common.security.ReadOnceChars;

/**
 * JavaFX FXML controller for the Authorizer / Supervisor view.
 * Loads pending orders, verifies the requester's {@code SHA256withRSA} signature,
 * collects Step-Up MFA via the anti-keylogger {@link VirtualKeypadController}, signs the
 * decision locally (wiping key material with {@code Arrays.fill}), and sends {@code ORDER_DECIDE}.
 */
public class AuthorizerController implements Initializable {

    private static final int OTP_DIGITS = 6;
    private static final char WIPE_CHAR = '\0';
    private static final String VIRTUAL_KEYPAD_FXML = "/securevault/client/vista/VirtualKeypad.fxml";
    private static final String EXT_P12 = ".p12";
    private static final String EXT_PFX = ".pfx";

    private static final String STYLE_INFO = "-fx-font-size: 12px; -fx-text-fill: #2c3e50;";
    private static final String STYLE_OK = "-fx-font-size: 12px; -fx-text-fill: #1e8449; -fx-font-weight: bold;";
    private static final String STYLE_ERR = "-fx-font-size: 12px; -fx-text-fill: #c0392b; -fx-font-weight: bold;";
    private static final String BADGE_VALID =
            "-fx-padding: 8 12 8 12; -fx-background-color: #d4efdf; -fx-text-fill: #145a32; -fx-font-weight: bold;";
    private static final String BADGE_INVALID =
            "-fx-padding: 8 12 8 12; -fx-background-color: #fadbd8; -fx-text-fill: #922b21; -fx-font-weight: bold;";
    private static final String BADGE_NEUTRAL =
            "-fx-padding: 8 12 8 12; -fx-background-color: #e5e8e8; -fx-text-fill: #2c3e50; -fx-font-weight: bold;";

    @FXML
    private Label lblSession;
    @FXML
    private TableView<PendingOrderRow> tblPendingOrders;
    @FXML
    private TableColumn<PendingOrderRow, String> colOrderId;
    @FXML
    private TableColumn<PendingOrderRow, String> colFolio;
    @FXML
    private TableColumn<PendingOrderRow, String> colAmount;
    @FXML
    private TableColumn<PendingOrderRow, String> colBeneficiary;
    @FXML
    private Label lblSignatureBadge;
    @FXML
    private Label lblOrderSummary;
    @FXML
    private Label lblBeneficiary;
    @FXML
    private TextArea txtOrderDescription;
    @FXML
    private ListView<String> listDetailFiles;
    @FXML
    private TextField txtComment;
    @FXML
    private TextField txtKeyFile;
    @FXML
    private PasswordField pwdKeystore;
    @FXML
    private VBox boxVirtualKeypad;
    @FXML
    private Button btnApprove;
    @FXML
    private Button btnReject;
    @FXML
    private Button btnRefresh;
    @FXML
    private Button btnRequestOtp;
    @FXML
    private Button btnLogout;
    @FXML
    private Label lblStatus;

    private final ObservableList<PendingOrderRow> pendingRows = FXCollections.observableArrayList();
    private final ObservableList<String> detailFiles = FXCollections.observableArrayList();

    private VirtualKeypadController virtualKeypad;
    private AuthorizerOrderGateway gateway;
    private Runnable onLogoutAction;
    private File selectedKeyFile;
    private SelectedOrderDetail currentDetail;
    private String activeStepUpChallengeId;

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        colOrderId.setCellValueFactory(c -> new SimpleStringProperty(String.valueOf(c.getValue().orderId)));
        colFolio.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().folio));
        colAmount.setCellValueFactory(c -> new SimpleStringProperty("$" + c.getValue().amount));
        colBeneficiary.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().beneficiary));
        tblPendingOrders.setItems(pendingRows);
        listDetailFiles.setItems(detailFiles);

        try {
            FXMLLoader loader = new FXMLLoader(AuthorizerController.class.getResource(VIRTUAL_KEYPAD_FXML));
            Parent keypadNode = loader.load();
            this.virtualKeypad = loader.getController();
            this.virtualKeypad.configure(OTP_DIGITS, OTP_DIGITS, this::updateDecisionButtons);
            boxVirtualKeypad.getChildren().setAll(keypadNode);
        } catch (IOException ex) {
            setStatus("Error cargando teclado virtual FXML: " + ex.getMessage(), STYLE_ERR);
        }

        tblPendingOrders.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal != null) {
                loadOrderDetail(newVal.orderId);
            }
        });
        updateDecisionButtons();
    }

    public void configureSession(
            String username,
            AuthorizerOrderGateway authorizerGateway,
            Runnable logoutCallback) {
        this.gateway = authorizerGateway;
        this.onLogoutAction = logoutCallback;
        lblSession.setText("Usuario: " + username + " | Rol: AUTHORIZER");
        loadPendingOrders();
    }

    @FXML
    private void handleRefresh(ActionEvent event) {
        loadPendingOrders();
    }

    @FXML
    private void handleSelectKeyFile(ActionEvent event) {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Seleccionar Llave Privada Local del Autorizador");
        chooser.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("Almacén PKCS12 (*.p12, *.pfx)", "*.p12", "*.pfx"),
                new FileChooser.ExtensionFilter("Llave privada PKCS#8 DER (*.der, *.key)", "*.der", "*.key")
        );
        File chosen = chooser.showOpenDialog(resolveWindow());
        if (chosen != null) {
            this.selectedKeyFile = chosen;
            txtKeyFile.setText(chosen.getAbsolutePath());
            updateDecisionButtons();
        }
    }

    @FXML
    private void handleRequestStepUpOtp(ActionEvent event) {
        if (gateway == null) {
            return;
        }
        setBusy(true);
        setStatus("Solicitando código OTP de Step-Up MFA al Core...", STYLE_INFO);
        Task<ClientResponse> task = new Task<ClientResponse>() {
            @Override
            protected ClientResponse call() throws Exception {
                return gateway.requestStepUpMfa();
            }
        };
        task.setOnSucceeded(ev -> {
            setBusy(false);
            ClientResponse resp = task.getValue();
            if (resp != null && resp.isSuccess()) {
                Object rawChallenge = resp.getData().get(OrderProtocol.FIELD_MFA_CHALLENGE_ID);
                this.activeStepUpChallengeId = rawChallenge instanceof String ? ((String) rawChallenge).trim() : null;
                if (virtualKeypad != null) {
                    virtualKeypad.resetAndShuffle();
                }
                setStatus("Código OTP emitido por el Core (revisa consola/correo). Ingrésalo en el teclado virtual.",
                        STYLE_OK);
            } else {
                setStatus("Error solicitando MFA: " + (resp == null ? "Sin respuesta" : resp.getMessage()), STYLE_ERR);
            }
        });
        task.setOnFailed(ev -> {
            setBusy(false);
            setStatus("Error de red solicitando MFA: " + task.getException().getMessage(), STYLE_ERR);
        });
        startDaemon(task, "sv-stepup-mfa");
    }

    @FXML
    private void handleApproveOrder(ActionEvent event) {
        submitDecision(OrderProtocol.DECISION_APPROVED);
    }

    @FXML
    private void handleRejectOrder(ActionEvent event) {
        submitDecision(OrderProtocol.DECISION_REJECTED);
    }

    @FXML
    private void handleLogout(ActionEvent event) {
        pwdKeystore.clear();
        if (virtualKeypad != null) {
            virtualKeypad.clearDigits();
        }
        selectedKeyFile = null;
        activeStepUpChallengeId = null;
        if (onLogoutAction != null) {
            onLogoutAction.run();
        }
    }

    private void loadPendingOrders() {
        if (gateway == null) {
            return;
        }
        setBusy(true);
        setStatus("Consultando órdenes pendientes (canal híbrido cifrado)...", STYLE_INFO);
        Task<ClientResponse> task = new Task<ClientResponse>() {
            @Override
            protected ClientResponse call() throws Exception {
                return gateway.listPendingOrders(OrderProtocol.DEFAULT_PAGE, OrderProtocol.DEFAULT_PAGE_SIZE);
            }
        };
        task.setOnSucceeded(ev -> {
            setBusy(false);
            ClientResponse resp = task.getValue();
            if (resp == null || !resp.isSuccess()) {
                setStatus("Error cargando pendientes: " + (resp == null ? "Sin respuesta" : resp.getMessage()),
                        STYLE_ERR);
                return;
            }
            pendingRows.clear();
            Object rawOrders = resp.getData().get(OrderProtocol.FIELD_ORDERS);
            if (rawOrders instanceof List) {
                for (Object item : (List<?>) rawOrders) {
                    if (item instanceof Map) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> m = (Map<String, Object>) item;
                        long id = ((Number) m.get(OrderProtocol.FIELD_ORDER_ID)).longValue();
                        pendingRows.add(new PendingOrderRow(
                                id,
                                String.valueOf(m.get(OrderProtocol.FIELD_FOLIO)),
                                String.valueOf(m.get(OrderProtocol.FIELD_AMOUNT)),
                                String.valueOf(m.get(OrderProtocol.FIELD_BENEFICIARY)),
                                String.valueOf(m.get(OrderProtocol.FIELD_REQUESTER_USERNAME))
                        ));
                    }
                }
            }
            clearDetail();
            setStatus("Órdenes pendientes cargadas: " + pendingRows.size(), STYLE_INFO);
        });
        task.setOnFailed(ev -> {
            setBusy(false);
            setStatus("Error de conexión: " + task.getException().getMessage(), STYLE_ERR);
        });
        startDaemon(task, "sv-load-pending");
    }

    private void loadOrderDetail(final long orderId) {
        if (gateway == null) {
            return;
        }
        setBusy(true);
        setStatus("Descifrando detalle y verificando firma SHA256withRSA del solicitante...", STYLE_INFO);
        Task<ClientResponse> task = new Task<ClientResponse>() {
            @Override
            protected ClientResponse call() throws Exception {
                return gateway.getOrderDetail(orderId);
            }
        };
        task.setOnSucceeded(ev -> {
            setBusy(false);
            ClientResponse resp = task.getValue();
            if (resp == null || !resp.isSuccess()) {
                setStatus("Error al consultar detalle: " + (resp == null ? "Sin respuesta" : resp.getMessage()),
                        STYLE_ERR);
                return;
            }
            Map<String, Object> d = resp.getData();
            long id = ((Number) d.get(OrderProtocol.FIELD_ORDER_ID)).longValue();
            String folio = String.valueOf(d.get(OrderProtocol.FIELD_FOLIO));
            String reqUser = String.valueOf(d.get(OrderProtocol.FIELD_REQUESTER_USERNAME));
            String amount = String.valueOf(d.get(OrderProtocol.FIELD_AMOUNT));
            String beneficiary = String.valueOf(d.get(OrderProtocol.FIELD_BENEFICIARY));
            String description = String.valueOf(d.get(OrderProtocol.FIELD_DESCRIPTION));
            String canonicalHash = String.valueOf(d.get(OrderProtocol.FIELD_CANONICAL_HASH));
            boolean sigValid = Boolean.TRUE.equals(d.get(OrderProtocol.FIELD_REQUESTER_SIGNATURE_VALID));

            this.currentDetail = new SelectedOrderDetail(id, folio, canonicalHash, sigValid);
            lblOrderSummary.setText("Folio: " + folio + " | Solicitante: " + reqUser + " | Monto: $" + amount);
            lblBeneficiary.setText("Beneficiario: " + beneficiary);
            txtOrderDescription.setText(description);

            detailFiles.clear();
            Object rawFiles = d.get(OrderProtocol.FIELD_FILES);
            if (rawFiles instanceof List) {
                for (Object item : (List<?>) rawFiles) {
                    if (item instanceof Map) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> fm = (Map<String, Object>) item;
                        detailFiles.add(fm.get(OrderProtocol.FIELD_FILENAME)
                                + " (" + fm.get(OrderProtocol.FIELD_MIME_TYPE)
                                + ", " + fm.get(OrderProtocol.FIELD_SIZE_BYTES) + " B) SHA-256: "
                                + fm.get(OrderProtocol.FIELD_SHA256));
                    }
                }
            }

            if (sigValid) {
                lblSignatureBadge.setText("Firma Digital SHA256withRSA del Solicitante: VÁLIDA E ÍNTEGRA");
                lblSignatureBadge.setStyle(BADGE_VALID);
            } else {
                lblSignatureBadge.setText("ALERTA: Firma Digital del Solicitante INVÁLIDA (posible manipulación)");
                lblSignatureBadge.setStyle(BADGE_INVALID);
            }
            updateDecisionButtons();
            setStatus("Detalle cargado y verificado criptográficamente.", STYLE_INFO);
        });
        task.setOnFailed(ev -> {
            setBusy(false);
            setStatus("Error cargando detalle: " + task.getException().getMessage(), STYLE_ERR);
        });
        startDaemon(task, "sv-load-detail");
    }

    private void submitDecision(final String decisionCode) {
        if (gateway == null || currentDetail == null) {
            setStatus("Selecciona primero una orden pendiente.", STYLE_ERR);
            return;
        }
        if (selectedKeyFile == null || !selectedKeyFile.isFile()) {
            setStatus("Selecciona tu archivo local de llave privada para firmar el dictamen.", STYLE_ERR);
            return;
        }
        if (virtualKeypad == null || !virtualKeypad.isReadyToSubmit()) {
            setStatus("Ingresa el código OTP de 6 dígitos en el teclado virtual.", STYLE_ERR);
            return;
        }

        final ReadOnceChars otpContainer = virtualKeypad.consumeAsReadOnceChars();
        final ReadOnceChars keystorePass = extractAndClearPasswordField(selectedKeyFile);
        if (isPkcs12File(selectedKeyFile) && keystorePass == null) {
            otpContainer.close();
            setStatus("Ingresa la contraseña de tu almacén PKCS12 (.p12).", STYLE_ERR);
            return;
        }

        final SelectedOrderDetail target = currentDetail;
        final String comment = txtComment.getText() == null ? "" : txtComment.getText().trim();
        final File keyFileSnapshot = selectedKeyFile;
        final String challengeIdSnapshot = activeStepUpChallengeId;

        setBusy(true);
        setStatus("Firmando dictamen con SHA256withRSA (No Repudio) y enviando al Core...", STYLE_INFO);

        Task<ClientResponse> task = new Task<ClientResponse>() {
            @Override
            protected ClientResponse call() throws Exception {
                try {
                    String decisionNonce = UUID.randomUUID().toString();
                    long decisionTimestampMs = System.currentTimeMillis();
                    String canonicalDecision = OrderCanonicalUtil.buildOrderDecisionCanonical(
                            target.orderId,
                            target.folio,
                            target.canonicalOrderHash,
                            decisionCode,
                            comment,
                            decisionNonce,
                            decisionTimestampMs
                    );
                    String sigBase64 = LocalPrivateKeySigner.signBase64AndWipe(
                            keyFileSnapshot,
                            keystorePass,
                            canonicalDecision.getBytes(StandardCharsets.UTF_8)
                    );
                    OrderDecisionRequest req = new OrderDecisionRequest(
                            target.orderId, decisionCode, comment, null, sigBase64, challengeIdSnapshot
                    );
                    return gateway.decideOrder(decisionNonce, decisionTimestampMs, req, otpContainer);
                } finally {
                    otpContainer.close();
                    if (keystorePass != null) {
                        keystorePass.close();
                    }
                }
            }
        };

        task.setOnSucceeded(ev -> {
            setBusy(false);
            if (virtualKeypad != null) {
                virtualKeypad.resetAndShuffle();
            }
            ClientResponse resp = task.getValue();
            if (resp != null && resp.isSuccess()) {
                activeStepUpChallengeId = null;
                txtComment.clear();
                setStatus("Dictamen registrado con No Repudio: " + decisionCode
                        + " (Folio " + target.folio + ")", STYLE_OK);
                loadPendingOrders();
            } else {
                String code = resp == null ? OrderProtocol.CODE_INTERNAL_ERROR : resp.getCode();
                String msg = resp == null ? "Sin respuesta" : resp.getMessage();
                if (OrderProtocol.CODE_UNAUTHORIZED.equals(code)) {
                    activeStepUpChallengeId = null;
                }
                setStatus("Rechazado [" + code + "]: " + msg, STYLE_ERR);
            }
        });
        task.setOnFailed(ev -> {
            setBusy(false);
            otpContainer.close();
            if (keystorePass != null) {
                keystorePass.close();
            }
            if (virtualKeypad != null) {
                virtualKeypad.resetAndShuffle();
            }
            setStatus("Error al firmar/enviar dictamen: " + task.getException().getMessage(), STYLE_ERR);
        });
        startDaemon(task, "sv-decide-order");
    }

    private ReadOnceChars extractAndClearPasswordField(File keyFile) {
        if (!isPkcs12File(keyFile)) {
            pwdKeystore.clear();
            return null;
        }
        CharSequence seq = pwdKeystore.getCharacters();
        if (seq == null || seq.length() == 0) {
            return null;
        }
        char[] chars = new char[seq.length()];
        for (int i = 0; i < seq.length(); i++) {
            chars[i] = seq.charAt(i);
        }
        pwdKeystore.clear();
        try {
            return new ReadOnceChars(chars);
        } finally {
            Arrays.fill(chars, WIPE_CHAR);
        }
    }

    private void clearDetail() {
        currentDetail = null;
        lblSignatureBadge.setText("Selecciona una orden pendiente para verificar su firma SHA256withRSA.");
        lblSignatureBadge.setStyle(BADGE_NEUTRAL);
        lblOrderSummary.setText("Folio: — | Solicitante: — | Monto: —");
        lblBeneficiary.setText("Beneficiario: —");
        txtOrderDescription.clear();
        detailFiles.clear();
        updateDecisionButtons();
    }

    private void updateDecisionButtons() {
        boolean canDecide = currentDetail != null
                && selectedKeyFile != null
                && virtualKeypad != null
                && virtualKeypad.isReadyToSubmit();
        btnApprove.setDisable(!canDecide || !currentDetail.signatureValid);
        btnReject.setDisable(!canDecide);
    }

    private void setBusy(boolean busy) {
        btnRefresh.setDisable(busy);
        btnRequestOtp.setDisable(busy);
        btnLogout.setDisable(busy);
        if (busy) {
            btnApprove.setDisable(true);
            btnReject.setDisable(true);
        } else {
            updateDecisionButtons();
        }
    }

    private void setStatus(String message, String style) {
        lblStatus.setText(message);
        lblStatus.setStyle(style);
    }

    private Window resolveWindow() {
        return tblPendingOrders.getScene() == null ? null : tblPendingOrders.getScene().getWindow();
    }

    private static boolean isPkcs12File(File file) {
        if (file == null) {
            return false;
        }
        String lower = file.getName().toLowerCase(Locale.ROOT);
        return lower.endsWith(EXT_P12) || lower.endsWith(EXT_PFX);
    }

    private static void startDaemon(Task<?> task, String name) {
        Thread t = new Thread(task, name);
        t.setDaemon(true);
        t.start();
    }

    public static final class PendingOrderRow {
        final long orderId;
        final String folio;
        final String amount;
        final String beneficiary;
        final String requesterUsername;

        PendingOrderRow(long orderId, String folio, String amount, String beneficiary, String requesterUsername) {
            this.orderId = orderId;
            this.folio = folio;
            this.amount = amount;
            this.beneficiary = beneficiary;
            this.requesterUsername = requesterUsername;
        }
    }

    private static final class SelectedOrderDetail {
        final long orderId;
        final String folio;
        final String canonicalOrderHash;
        final boolean signatureValid;

        SelectedOrderDetail(long orderId, String folio, String canonicalOrderHash, boolean signatureValid) {
            this.orderId = orderId;
            this.folio = folio;
            this.canonicalOrderHash = canonicalOrderHash;
            this.signatureValid = signatureValid;
        }
    }
}
