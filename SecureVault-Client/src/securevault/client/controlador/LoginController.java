package securevault.client.controlador;

import java.net.URL;
import java.util.Arrays;
import java.util.ResourceBundle;
import java.util.function.Consumer;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import securevault.client.security.AuthService;
import securevault.client.security.ClientSession;
import securevault.common.security.ReadOnceChars;

/**
 * FXML controller for the two-step JavaFX authentication view:
 * Step 1 captures username + password (extracted char-by-char into {@link ReadOnceChars});
 * Step 2 captures OTP/PIN strictly through {@link VirtualKeypadController}.
 */
public class LoginController implements Initializable {

    private static final char WIPE_CHAR = '\0';
    private static final String STYLE_INFO = "-fx-text-fill: #2C3E50;";
    private static final String STYLE_ERROR = "-fx-text-fill: #C0392B;";

    @FXML
    private VBox stepCredentialsBox;
    @FXML
    private TextField usernameField;
    @FXML
    private PasswordField passwordField;
    @FXML
    private Button loginButton;

    @FXML
    private VBox stepMfaBox;
    @FXML
    private Label mfaInfoLabel;
    @FXML
    private VirtualKeypadController keypadViewController;
    @FXML
    private Button verifyMfaButton;
    @FXML
    private Button cancelMfaButton;

    @FXML
    private Label statusLabel;
    @FXML
    private ProgressIndicator progress;

    private AuthService authService;
    private Consumer<ClientSession> onAuthenticated;
    private String pendingChallengeId;

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        if (keypadViewController != null) {
            keypadViewController.setOnLengthChanged(this::onKeypadLengthChanged);
        }
        verifyMfaButton.setDisable(true);
    }

    public void configure(AuthService authService, Consumer<ClientSession> onAuthenticated) {
        this.authService = authService;
        this.onAuthenticated = onAuthenticated;
        resetToCredentials();
    }

    @FXML
    private void handleSubmitCredentials(ActionEvent event) {
        submitCredentials();
    }

    @FXML
    private void handleSubmitMfa(ActionEvent event) {
        submitMfa();
    }

    @FXML
    private void handleCancelMfa(ActionEvent event) {
        resetToCredentials();
    }

    private void submitCredentials() {
        String username = usernameField.getText() == null ? "" : usernameField.getText().trim();
        CharSequence seq = passwordField.getCharacters();
        if (username.isEmpty() || seq.length() == 0) {
            showError("Ingresa usuario y contraseña.");
            return;
        }

        char[] rawChars = new char[seq.length()];
        for (int i = 0; i < rawChars.length; i++) {
            rawChars[i] = seq.charAt(i);
        }
        passwordField.clear();
        ReadOnceChars passwordContainer = new ReadOnceChars(rawChars);
        Arrays.fill(rawChars, WIPE_CHAR);

        setBusy(true, "Autenticando credenciales (cifrado híbrido)...");
        Task<AuthService.MfaChallengeResult> task = new Task<AuthService.MfaChallengeResult>() {
            @Override
            protected AuthService.MfaChallengeResult call() throws Exception {
                return authService.login(username, passwordContainer);
            }
        };
        task.setOnSucceeded(e -> {
            passwordContainer.close();
            setBusy(false, "");
            AuthService.MfaChallengeResult challenge = task.getValue();
            pendingChallengeId = challenge.getChallengeId();
            showMfaStep(challenge.getExpiresInSec());
        });
        task.setOnFailed(e -> {
            passwordContainer.close();
            setBusy(false, "");
            Throwable ex = task.getException();
            showError(ex != null && ex.getMessage() != null ? ex.getMessage() : "Error de autenticación.");
        });
        runBackground(task);
    }

    private void submitMfa() {
        if (pendingChallengeId == null || keypadViewController == null || !keypadViewController.isReadyToSubmit()) {
            showError("Ingresa el código MFA completo usando el teclado virtual.");
            return;
        }
        ReadOnceChars otpContainer = keypadViewController.consumeAsReadOnceChars();
        String challengeId = pendingChallengeId;

        setBusy(true, "Verificando código MFA...");
        Task<ClientSession> task = new Task<ClientSession>() {
            @Override
            protected ClientSession call() throws Exception {
                return authService.verifyMfa(challengeId, otpContainer);
            }
        };
        task.setOnSucceeded(e -> {
            otpContainer.close();
            setBusy(false, "");
            pendingChallengeId = null;
            if (onAuthenticated != null) {
                onAuthenticated.accept(task.getValue());
            }
        });
        task.setOnFailed(e -> {
            otpContainer.close();
            setBusy(false, "");
            if (keypadViewController != null) {
                keypadViewController.resetAndShuffle();
            }
            Throwable ex = task.getException();
            showError(ex != null && ex.getMessage() != null ? ex.getMessage() : "Código MFA inválido.");
        });
        runBackground(task);
    }

    private void showMfaStep(long expiresInSec) {
        stepCredentialsBox.setVisible(false);
        stepCredentialsBox.setManaged(false);
        mfaInfoLabel.setText("Ingresa tu PIN/OTP de 6 a 8 dígitos (expira en " + expiresInSec + " s):");
        if (keypadViewController != null) {
            keypadViewController.resetAndShuffle();
        }
        stepMfaBox.setVisible(true);
        stepMfaBox.setManaged(true);
    }

    public void resetToCredentials() {
        pendingChallengeId = null;
        passwordField.clear();
        if (keypadViewController != null) {
            keypadViewController.clearDigits();
        }
        stepMfaBox.setVisible(false);
        stepMfaBox.setManaged(false);
        stepCredentialsBox.setVisible(true);
        stepCredentialsBox.setManaged(true);
        statusLabel.setText("");
    }

    private void setBusy(boolean busy, String message) {
        progress.setVisible(busy);
        loginButton.setDisable(busy);
        verifyMfaButton.setDisable(busy || keypadViewController == null || !keypadViewController.isReadyToSubmit());
        cancelMfaButton.setDisable(busy);
        statusLabel.setStyle(STYLE_INFO);
        statusLabel.setText(message);
    }

    private void onKeypadLengthChanged() {
        verifyMfaButton.setDisable(keypadViewController == null || !keypadViewController.isReadyToSubmit());
    }

    private void showError(String message) {
        statusLabel.setStyle(STYLE_ERROR);
        statusLabel.setText(message);
    }

    private static void runBackground(Task<?> task) {
        Thread worker = new Thread(task, "sv-auth-worker");
        worker.setDaemon(true);
        worker.start();
    }
}
