package securevault.client.controlador;

import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import securevault.client.security.AuthService;
import securevault.client.security.ClientSession;

/**
 * FXML controller for the fallback post-login session view displaying verified role and logout.
 */
public class AuthenticatedShellController {

    @FXML
    private Label userLabel;
    @FXML
    private Label roleLabel;
    @FXML
    private Label statusLabel;
    @FXML
    private Button logoutBtn;

    private AuthService authService;
    private ClientSession session;
    private Runnable onLoggedOut;

    public void configure(AuthService authService, ClientSession session, Runnable onLoggedOut) {
        this.authService = authService;
        this.session = session;
        this.onLoggedOut = onLoggedOut;
        userLabel.setText("Usuario: " + session.getUsername());
        roleLabel.setText("Rol asignado: " + session.getRole());
        statusLabel.setText("Canal cifrado (RSA-2048 + AES-256-GCM) activo.");
        logoutBtn.setDisable(false);
    }

    @FXML
    private void handleLogout(ActionEvent event) {
        if (authService == null || session == null) {
            if (onLoggedOut != null) {
                onLoggedOut.run();
            }
            return;
        }
        logoutBtn.setDisable(true);
        statusLabel.setText("Revocando token y limpiando sesión...");
        Task<Void> task = new Task<Void>() {
            @Override
            protected Void call() throws Exception {
                authService.logout(session);
                return null;
            }
        };
        task.setOnSucceeded(ev -> {
            if (onLoggedOut != null) {
                onLoggedOut.run();
            }
        });
        task.setOnFailed(ev -> {
            session.clear();
            if (onLoggedOut != null) {
                onLoggedOut.run();
            }
        });
        Thread t = new Thread(task, "sv-logout-worker");
        t.setDaemon(true);
        t.start();
    }
}
