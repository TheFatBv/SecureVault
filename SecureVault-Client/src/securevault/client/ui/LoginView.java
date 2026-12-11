package securevault.client.ui;

import java.util.Arrays;
import java.util.function.Consumer;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import securevault.client.security.AuthService;
import securevault.client.security.ClientSession;
import securevault.common.security.ReadOnceChars;

/**
 * Two-step JavaFX authentication view:
 * Step 1 captures username + password (extracted char-by-char into {@link ReadOnceChars});
 * Step 2 captures OTP/PIN strictly through {@link VirtualKeypadPane}.
 */
public final class LoginView extends VBox {

    private static final char WIPE_CHAR = '\0';

    private final AuthService authService;
    private final Consumer<ClientSession> onAuthenticated;

    private final VBox stepCredentialsBox = new VBox(10);
    private final TextField usernameField = new TextField();
    private final PasswordField passwordField = new PasswordField();
    private final Button loginButton = new Button("Iniciar Sesión");

    private final VBox stepMfaBox = new VBox(10);
    private final Label mfaInfoLabel = new Label();
    private final VirtualKeypadPane keypadPane;
    private final Button verifyMfaButton = new Button("Verificar MFA");
    private final Button cancelMfaButton = new Button("Cancelar");

    private final Label statusLabel = new Label();
    private final ProgressIndicator progress = new ProgressIndicator();

    private String pendingChallengeId;

    public LoginView(AuthService authService, Consumer<ClientSession> onAuthenticated) {
        this.authService = authService;
        this.onAuthenticated = onAuthenticated;

        setSpacing(14);
        setPadding(new Insets(24));
        setAlignment(Pos.CENTER);

        Label titleLabel = new Label("SecureVault — Acceso Seguro");
        titleLabel.setStyle("-fx-font-size: 18px; -fx-font-weight: bold;");

        usernameField.setPromptText("Usuario (ej. operator1)");
        passwordField.setPromptText("Contraseña");
        loginButton.setMaxWidth(Double.MAX_VALUE);
        loginButton.setDefaultButton(true);
        loginButton.setOnAction(e -> submitCredentials());

        stepCredentialsBox.getChildren().addAll(
                new Label("Usuario:"),
                usernameField,
                new Label("Contraseña:"),
                passwordField,
                loginButton
        );

        keypadPane = new VirtualKeypadPane(this::onKeypadLengthChanged);
        verifyMfaButton.setDisable(true);
        verifyMfaButton.setOnAction(e -> submitMfa());
        cancelMfaButton.setOnAction(e -> resetToCredentials());

        HBox mfaActions = new HBox(10, cancelMfaButton, verifyMfaButton);
        mfaActions.setAlignment(Pos.CENTER);

        stepMfaBox.setAlignment(Pos.CENTER);
        stepMfaBox.getChildren().addAll(mfaInfoLabel, keypadPane, mfaActions);
        stepMfaBox.setVisible(false);
        stepMfaBox.setManaged(false);

        progress.setMaxSize(24, 24);
        progress.setVisible(false);
        statusLabel.setWrapText(true);

        getChildren().addAll(titleLabel, stepCredentialsBox, stepMfaBox, progress, statusLabel);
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
        if (pendingChallengeId == null || !keypadPane.isReadyToSubmit()) {
            showError("Ingresa el código MFA completo usando el teclado virtual.");
            return;
        }
        ReadOnceChars otpContainer = keypadPane.consumeAsReadOnceChars();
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
            onAuthenticated.accept(task.getValue());
        });
        task.setOnFailed(e -> {
            otpContainer.close();
            setBusy(false, "");
            keypadPane.resetAndShuffle();
            Throwable ex = task.getException();
            showError(ex != null && ex.getMessage() != null ? ex.getMessage() : "Código MFA inválido.");
        });
        runBackground(task);
    }

    private void showMfaStep(long expiresInSec) {
        stepCredentialsBox.setVisible(false);
        stepCredentialsBox.setManaged(false);
        mfaInfoLabel.setText("Ingresa tu PIN/OTP de 6 a 8 dígitos (expira en " + expiresInSec + " s):");
        keypadPane.resetAndShuffle();
        stepMfaBox.setVisible(true);
        stepMfaBox.setManaged(true);
    }

    public void resetToCredentials() {
        pendingChallengeId = null;
        passwordField.clear();
        keypadPane.clearDigits();
        stepMfaBox.setVisible(false);
        stepMfaBox.setManaged(false);
        stepCredentialsBox.setVisible(true);
        stepCredentialsBox.setManaged(true);
        statusLabel.setText("");
    }

    private void setBusy(boolean busy, String message) {
        progress.setVisible(busy);
        loginButton.setDisable(busy);
        verifyMfaButton.setDisable(busy || !keypadPane.isReadyToSubmit());
        cancelMfaButton.setDisable(busy);
        statusLabel.setStyle("-fx-text-fill: #2C3E50;");
        statusLabel.setText(message);
    }

    private void onKeypadLengthChanged() {
        verifyMfaButton.setDisable(keypadPane == null || !keypadPane.isReadyToSubmit());
    }

    private void showError(String message) {
        statusLabel.setStyle("-fx-text-fill: #C0392B;");
        statusLabel.setText(message);
    }

    private static void runBackground(Task<?> task) {
        Thread worker = new Thread(task, "sv-auth-worker");
        worker.setDaemon(true);
        worker.start();
    }
}
