package securevault.client;

import javafx.application.Application;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;
import securevault.client.config.ClientConfig;
import securevault.client.net.HybridTransportClient;
import securevault.client.security.AuthService;
import securevault.client.security.ClientSession;
import securevault.client.ui.AuthenticatedShellView;
import securevault.client.ui.LoginView;

/**
 * JavaFX entry point for SecureVault-Client.
 */
public class SecureVaultClient extends Application {

    private static final String APP_TITLE = "SecureVault Client — Acceso Seguro";
    private static final int WINDOW_WIDTH = 520;
    private static final int WINDOW_HEIGHT = 540;

    private final StackPane root = new StackPane();
    private ClientSession activeSession;

    @Override
    public void start(Stage primaryStage) {
        try {
            ClientConfig config = ClientConfig.fromEnv();
            HybridTransportClient transport = new HybridTransportClient(config);
            AuthService authService = new AuthService(transport);
            showLogin(authService);
        } catch (Exception ex) {
            Label err = new Label("Error de configuración del cliente: " + ex.getMessage());
            err.setWrapText(true);
            root.getChildren().setAll(err);
        }

        Scene scene = new Scene(root, WINDOW_WIDTH, WINDOW_HEIGHT);
        primaryStage.setTitle(APP_TITLE);
        primaryStage.setScene(scene);
        primaryStage.show();
    }

    private void showLogin(AuthService authService) {
        LoginView loginView = new LoginView(authService, session -> {
            this.activeSession = session;
            root.getChildren().setAll(new AuthenticatedShellView(authService, session, () -> {
                this.activeSession = null;
                showLogin(authService);
            }));
        });
        root.getChildren().setAll(loginView);
    }

    @Override
    public void stop() {
        if (activeSession != null) {
            activeSession.clear();
            activeSession = null;
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}
