package securevault.client.ui;

import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.VBox;
import securevault.client.security.AuthService;
import securevault.client.security.ClientSession;

/**
 * Day 4 post-login session view displaying verified role and secure logout.
 * Will route to role-specific workspaces in Days 5 and 6.
 */
public final class AuthenticatedShellView extends VBox {

    public AuthenticatedShellView(
            AuthService authService,
            ClientSession session,
            Runnable onLoggedOut) {
        setSpacing(12);
        setPadding(new Insets(24));
        setAlignment(Pos.CENTER);

        Label title = new Label("Sesión Autenticada — SecureVault");
        title.setStyle("-fx-font-size: 17px; -fx-font-weight: bold;");

        Label userLabel = new Label("Usuario: " + session.getUsername());
        Label roleLabel = new Label("Rol asignado: " + session.getRole());
        Label statusLabel = new Label("Canal cifrado (RSA-2048 + AES-256-GCM) activo.");

        Button logoutBtn = new Button("Cerrar Sesión");
        logoutBtn.setOnAction(e -> {
            logoutBtn.setDisable(true);
            statusLabel.setText("Revocando token y limpiando sesión...");
            Task<Void> task = new Task<Void>() {
                @Override
                protected Void call() throws Exception {
                    authService.logout(session);
                    return null;
                }
            };
            task.setOnSucceeded(ev -> onLoggedOut.run());
            task.setOnFailed(ev -> {
                session.clear();
                onLoggedOut.run();
            });
            Thread t = new Thread(task, "sv-logout-worker");
            t.setDaemon(true);
            t.start();
        });

        getChildren().addAll(title, userLabel, roleLabel, statusLabel, logoutBtn);
    }
}
