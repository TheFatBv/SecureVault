package securevault.client.controlador;

import java.io.File;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.ResourceBundle;
import java.util.UUID;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import securevault.client.net.OrderSubmissionGateway;
import securevault.client.net.OrderSubmissionGateway.OrderSubmissionResult;
import securevault.client.security.LocalPrivateKeySigner;
import securevault.common.crypto.AesGcmUtil;
import securevault.common.crypto.OrderCanonicalUtil;
import securevault.common.net.OrderAttachmentDto;
import securevault.common.net.OrderCreateRequest;
import securevault.common.net.OrderProtocol;
import securevault.common.security.ReadOnceChars;

/**
 * JavaFX FXML controller for the Operator / Requester view.
 * Collects critical financial order data and 1..3 supporting files, signs the canonical
 * payload locally with {@code SHA256withRSA} (wiping key material via {@code Arrays.fill}),
 * and submits {@code ORDER_CREATE} through the encrypted {@link OrderSubmissionGateway}.
 */
public class OperatorOrderController implements Initializable {

    private static final String FOLIO_PREFIX = "ORD-";
    private static final DateTimeFormatter FOLIO_DATE_FMT = DateTimeFormatter.ofPattern("yyyyMMdd");
    private static final int FOLIO_SUFFIX_LEN = 6;
    private static final int AMOUNT_SCALE = 2;
    private static final BigDecimal MIN_AMOUNT = new BigDecimal("0.01");
    private static final BigDecimal MAX_AMOUNT = new BigDecimal("10000000.00");
    private static final int MIN_DESC_LEN = 5;
    private static final int MAX_DESC_LEN = 500;
    private static final int MIN_BENEFICIARY_LEN = 3;
    private static final char WIPE_CHAR = '\0';

    private static final String EXT_PDF = ".pdf";
    private static final String EXT_PNG = ".png";
    private static final String EXT_JPG = ".jpg";
    private static final String EXT_JPEG = ".jpeg";
    private static final String EXT_P12 = ".p12";
    private static final String EXT_PFX = ".pfx";
    private static final String MIME_PDF = "application/pdf";
    private static final String MIME_PNG = "image/png";
    private static final String MIME_JPEG = "image/jpeg";

    private static final String STYLE_INFO = "-fx-font-size: 12px; -fx-text-fill: #2c3e50;";
    private static final String STYLE_OK = "-fx-font-size: 12px; -fx-text-fill: #1e8449; -fx-font-weight: bold;";
    private static final String STYLE_ERR = "-fx-font-size: 12px; -fx-text-fill: #c0392b; -fx-font-weight: bold;";

    @FXML
    private Label lblOperatorSession;
    @FXML
    private TextField txtFolio;
    @FXML
    private TextField txtAmount;
    @FXML
    private TextField txtBeneficiary;
    @FXML
    private TextArea txtDescription;
    @FXML
    private ListView<File> listAttachments;
    @FXML
    private TextField txtKeyFilePath;
    @FXML
    private PasswordField pwdKeystore;
    @FXML
    private Label lblStatus;
    @FXML
    private Button btnSignAndSend;
    @FXML
    private Button btnAddAttachment;
    @FXML
    private Button btnRemoveAttachment;
    @FXML
    private Button btnLogout;

    private final ObservableList<File> selectedFiles = FXCollections.observableArrayList();
    private File selectedKeyFile;
    private OrderSubmissionGateway submissionGateway;
    private Runnable onLogoutAction;

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        listAttachments.setItems(selectedFiles);
        generateNewFolio();
    }

    public void configureSession(
            String operatorUsername,
            OrderSubmissionGateway gateway,
            Runnable logoutCallback) {
        this.submissionGateway = gateway;
        this.onLogoutAction = logoutCallback;
        lblOperatorSession.setText("Usuario: " + operatorUsername + " | Rol: OPERATOR");
    }

    @FXML
    private void handleGenerateFolio(ActionEvent event) {
        generateNewFolio();
    }

    @FXML
    private void handleAddAttachment(ActionEvent event) {
        if (selectedFiles.size() >= OrderProtocol.MAX_ATTACHMENTS) {
            setStatus("Máximo 3 documentos de respaldo por orden.", STYLE_ERR);
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Seleccionar Documento de Respaldo");
        chooser.getExtensionFilters().add(
                new FileChooser.ExtensionFilter("Documentos permitidos (PDF, PNG, JPG)", "*.pdf", "*.png", "*.jpg", "*.jpeg")
        );
        File chosen = chooser.showOpenDialog(resolveWindow());
        if (chosen == null) {
            return;
        }
        if (chosen.length() <= 0 || chosen.length() > OrderProtocol.MAX_ATTACHMENT_BYTES) {
            setStatus("El archivo debe pesar entre 1 byte y 10 MiB.", STYLE_ERR);
            return;
        }
        if (resolveAllowedMime(chosen.getName()) == null) {
            setStatus("Extensión no permitida. Solo PDF, PNG o JPG.", STYLE_ERR);
            return;
        }
        selectedFiles.add(chosen);
        setStatus("Adjunto agregado (" + selectedFiles.size() + "/3): " + chosen.getName(), STYLE_INFO);
    }

    @FXML
    private void handleRemoveAttachment(ActionEvent event) {
        File selected = listAttachments.getSelectionModel().getSelectedItem();
        if (selected != null) {
            selectedFiles.remove(selected);
            setStatus("Adjunto eliminado.", STYLE_INFO);
        }
    }

    @FXML
    private void handleSelectKeyFile(ActionEvent event) {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Seleccionar Llave Privada Local RSA");
        chooser.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("Almacén PKCS12 (*.p12, *.pfx)", "*.p12", "*.pfx"),
                new FileChooser.ExtensionFilter("Llave privada PKCS#8 DER (*.der, *.key)", "*.der", "*.key")
        );
        File chosen = chooser.showOpenDialog(resolveWindow());
        if (chosen != null) {
            this.selectedKeyFile = chosen;
            txtKeyFilePath.setText(chosen.getAbsolutePath());
            setStatus("Llave local seleccionada: " + chosen.getName(), STYLE_INFO);
        }
    }

    @FXML
    private void handleSignAndSend(ActionEvent event) {
        if (submissionGateway == null) {
            setStatus("Canal seguro de red no configurado. Conecta primero el cliente híbrido.", STYLE_ERR);
            return;
        }

        final String folio = safeTrim(txtFolio.getText()).toUpperCase(Locale.ROOT);
        final String rawAmount = safeTrim(txtAmount.getText());
        final String beneficiary = safeTrim(txtBeneficiary.getText());
        final String description = safeTrim(txtDescription.getText());

        String validationError = validateLocalInputs(folio, rawAmount, beneficiary, description);
        if (validationError != null) {
            setStatus(validationError, STYLE_ERR);
            return;
        }

        final String canonicalAmount = new BigDecimal(rawAmount)
                .setScale(AMOUNT_SCALE, RoundingMode.UNNECESSARY)
                .toPlainString();
        final List<File> filesSnapshot = new ArrayList<>(selectedFiles);
        final File keyFileSnapshot = selectedKeyFile;

        final ReadOnceChars passwordContainer = extractAndClearPasswordField(keyFileSnapshot);
        if (isPkcs12File(keyFileSnapshot) && passwordContainer == null) {
            setStatus("Ingresa la contraseña de tu almacén PKCS12 (.p12) para firmar.", STYLE_ERR);
            return;
        }

        setBusy(true);
        setStatus("Calculando SHA-256, firmando con SHA256withRSA y enviando orden cifrada...", STYLE_INFO);

        Task<OrderSubmissionResult> submitTask = new Task<OrderSubmissionResult>() {
            @Override
            protected OrderSubmissionResult call() throws Exception {
                List<OrderAttachmentDto> attachmentDtos = new ArrayList<>(filesSnapshot.size());
                List<String> fileHashes = new ArrayList<>(filesSnapshot.size());

                for (File file : filesSnapshot) {
                    byte[] rawBytes = Files.readAllBytes(file.toPath());
                    try {
                        String sha256 = OrderCanonicalUtil.sha256Hex(rawBytes);
                        String b64 = Base64.getEncoder().encodeToString(rawBytes);
                        String mime = resolveAllowedMime(file.getName());
                        attachmentDtos.add(new OrderAttachmentDto(file.getName(), mime, b64, sha256));
                        fileHashes.add(sha256);
                    } finally {
                        AesGcmUtil.wipe(rawBytes);
                    }
                }

                String requestNonce = UUID.randomUUID().toString();
                long requestTimestampMs = System.currentTimeMillis();
                String canonicalPayload = OrderCanonicalUtil.buildOrderCreateCanonical(
                        folio,
                        canonicalAmount,
                        beneficiary,
                        description,
                        requestNonce,
                        requestTimestampMs,
                        fileHashes
                );
                String canonicalHash = OrderCanonicalUtil.sha256Hex(canonicalPayload);

                String signatureBase64 = LocalPrivateKeySigner.signBase64AndWipe(
                        keyFileSnapshot,
                        passwordContainer,
                        canonicalPayload.getBytes(StandardCharsets.UTF_8)
                );

                OrderCreateRequest orderRequest = new OrderCreateRequest(
                        folio,
                        canonicalAmount,
                        beneficiary,
                        description,
                        attachmentDtos,
                        canonicalHash,
                        signatureBase64
                );

                System.out.println("[Cliente][Operador] Orden firmada localmente (llave limpiada con Arrays.fill). Enviando folio="
                        + folio);
                return submissionGateway.submitOrderCreate(requestNonce, requestTimestampMs, orderRequest);
            }
        };

        submitTask.setOnSucceeded(evt -> {
            setBusy(false);
            OrderSubmissionResult res = submitTask.getValue();
            if (res != null && res.isOk()) {
                setStatus("Orden registrada y cifrada en Core. ID=" + res.getOrderId()
                        + " | Folio=" + res.getFolio(), STYLE_OK);
                clearOrderForm();
            } else {
                String code = res == null ? OrderProtocol.CODE_INTERNAL_ERROR : res.getCode();
                String msg = res == null ? "Sin respuesta del servidor." : res.getMessage();
                setStatus("Rechazado [" + code + "]: " + msg, STYLE_ERR);
            }
        });

        submitTask.setOnFailed(evt -> {
            setBusy(false);
            if (passwordContainer != null) {
                passwordContainer.close();
            }
            Throwable err = submitTask.getException();
            String msg = err == null ? "Error desconocido al firmar/enviar." : err.getMessage();
            setStatus("Error: " + msg, STYLE_ERR);
        });

        Thread worker = new Thread(submitTask, "operator-order-submit");
        worker.setDaemon(true);
        worker.start();
    }

    @FXML
    private void handleLogout(ActionEvent event) {
        pwdKeystore.clear();
        selectedKeyFile = null;
        txtKeyFilePath.clear();
        if (onLogoutAction != null) {
            onLogoutAction.run();
        }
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
        char[] passChars = new char[seq.length()];
        for (int i = 0; i < seq.length(); i++) {
            passChars[i] = seq.charAt(i);
        }
        pwdKeystore.clear();
        try {
            return new ReadOnceChars(passChars);
        } finally {
            Arrays.fill(passChars, WIPE_CHAR);
        }
    }

    private String validateLocalInputs(String folio, String rawAmount, String beneficiary, String description) {
        if (folio.length() < 6 || folio.length() > 36) {
            return "Folio inválido (6-36 caracteres alfanuméricos o '-').";
        }
        try {
            BigDecimal amount = new BigDecimal(rawAmount);
            if (amount.scale() > AMOUNT_SCALE
                    || amount.compareTo(MIN_AMOUNT) < 0
                    || amount.compareTo(MAX_AMOUNT) > 0) {
                return "Monto fuera de rango (0.01 a 10,000,000.00 con máx. 2 decimales).";
            }
        } catch (NumberFormatException ex) {
            return "Formato de monto numérico inválido.";
        }
        if (beneficiary.length() < MIN_BENEFICIARY_LEN) {
            return "El beneficiario debe tener al menos 3 caracteres.";
        }
        if (description.length() < MIN_DESC_LEN || description.length() > MAX_DESC_LEN) {
            return "La descripción debe tener entre 5 y 500 caracteres.";
        }
        if (selectedFiles.size() < OrderProtocol.MIN_ATTACHMENTS
                || selectedFiles.size() > OrderProtocol.MAX_ATTACHMENTS) {
            return "Debes adjuntar entre 1 y 3 documentos de respaldo.";
        }
        if (selectedKeyFile == null || !selectedKeyFile.isFile()) {
            return "Debes seleccionar tu archivo local de llave privada para firmar.";
        }
        return null;
    }

    private void generateNewFolio() {
        String datePart = LocalDate.now().format(FOLIO_DATE_FMT);
        String suffix = UUID.randomUUID().toString().replace("-", "")
                .substring(0, FOLIO_SUFFIX_LEN)
                .toUpperCase(Locale.ROOT);
        txtFolio.setText(FOLIO_PREFIX + datePart + "-" + suffix);
    }

    private void clearOrderForm() {
        generateNewFolio();
        txtAmount.clear();
        txtBeneficiary.clear();
        txtDescription.clear();
        selectedFiles.clear();
    }

    private void setBusy(boolean busy) {
        btnSignAndSend.setDisable(busy);
        btnAddAttachment.setDisable(busy);
        btnRemoveAttachment.setDisable(busy);
        btnLogout.setDisable(busy);
    }

    private void setStatus(String message, String style) {
        lblStatus.setText(message);
        lblStatus.setStyle(style);
    }

    private Window resolveWindow() {
        return txtFolio.getScene() == null ? null : txtFolio.getScene().getWindow();
    }

    private static boolean isPkcs12File(File file) {
        if (file == null) {
            return false;
        }
        String lower = file.getName().toLowerCase(Locale.ROOT);
        return lower.endsWith(EXT_P12) || lower.endsWith(EXT_PFX);
    }

    private static String resolveAllowedMime(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        if (lower.endsWith(EXT_PDF)) {
            return MIME_PDF;
        }
        if (lower.endsWith(EXT_PNG)) {
            return MIME_PNG;
        }
        if (lower.endsWith(EXT_JPG) || lower.endsWith(EXT_JPEG)) {
            return MIME_JPEG;
        }
        return null;
    }

    private static String safeTrim(String text) {
        return text == null ? "" : text.trim();
    }
}
