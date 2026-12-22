package securevault.client;

import java.io.IOException;
import javafx.application.Application;
import javafx.concurrent.Task;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;
import securevault.client.config.ClientConfig;
import securevault.client.controlador.AuditorController;
import securevault.client.controlador.AuthenticatedShellController;
import securevault.client.controlador.AuthorizerController;
import securevault.client.controlador.LoginController;
import securevault.client.controlador.OperatorOrderController;
import securevault.client.net.AuditGateway;
import securevault.client.net.AuthorizerOrderGateway;
import securevault.client.net.HybridOrderSubmissionGateway;
import securevault.client.net.HybridTransportClient;
import securevault.client.security.AuthService;
import securevault.client.security.ClientSession;

/**
 * JavaFX entry point for SecureVault-Client.
 * Runs Login + MFA (Virtual Keypad) and routes all 3 strictly isolated RBAC roles
 * ({@code OPERATOR}, {@code AUTHORIZER}, {@code AUDITOR}) to their dedicated workspaces.
 */
public class SecureVaultClient extends Application {

    private static final String APP_TITLE_LOGIN = "SecureVault Client — Acceso Seguro";
    private static final String APP_TITLE_OPERATOR = "SecureVault Client — Operador / Solicitante";
    private static final String APP_TITLE_AUTHORIZER = "SecureVault Client — Autorizador / Supervisor";
    private static final String APP_TITLE_AUDITOR = "SecureVault Client — Oficial de Seguridad / Auditor";

    private static final String LOGIN_FXML = "/securevault/client/vista/LoginView.fxml";
    private static final String SHELL_FXML = "/securevault/client/vista/AuthenticatedShellView.fxml";
    private static final String OPERATOR_FXML = "/securevault/client/vista/OperatorOrderView.fxml";
    private static final String AUTHORIZER_FXML = "/securevault/client/vista/AuthorizerView.fxml";
    private static final String AUDITOR_FXML = "/securevault/client/vista/AuditorView.fxml";

    private static final String ROLE_OPERATOR = "OPERATOR";
    private static final String ROLE_AUTHORIZER = "AUTHORIZER";
    private static final String ROLE_AUDITOR = "AUDITOR";

    private static final int LOGIN_WIDTH = 520;
    private static final int LOGIN_HEIGHT = 540;
    private static final int OPERATOR_WIDTH = 860;
    private static final int OPERATOR_HEIGHT = 700;
    private static final int WORKSPACE_WIDTH = 1080;
    private static final int WORKSPACE_HEIGHT = 740;

    private final StackPane root = new StackPane();
    private Stage primaryStage;
    private HybridTransportClient transport;
    private AuthService authService;
    private ClientSession activeSession;

    @Override
    public void start(Stage stage) {
        this.primaryStage = stage;
        try {
            ClientConfig config = ClientConfig.fromEnv();
            this.transport = new HybridTransportClient(config);
            this.authService = new AuthService(transport);
            showLogin();
        } catch (Exception ex) {
            Label err = new Label("Error de configuración del cliente: " + ex.getMessage());
            err.setWrapText(true);
            root.getChildren().setAll(err);
        }

        Scene scene = new Scene(root, LOGIN_WIDTH, LOGIN_HEIGHT);
        primaryStage.setTitle(APP_TITLE_LOGIN);
        primaryStage.setScene(scene);
        primaryStage.show();
    }

    private void showLogin() {
        try {
            FXMLLoader loader = new FXMLLoader(SecureVaultClient.class.getResource(LOGIN_FXML));
            Parent loginView = loader.load();
            LoginController ctrl = loader.getController();
            ctrl.configure(authService, session -> {
                this.activeSession = session;
                routeAuthenticatedSession(session);
            });
            root.getChildren().setAll(loginView);
        } catch (IOException ex) {
            Label err = new Label("Error cargando vista de acceso: " + ex.getMessage());
            err.setWrapText(true);
            root.getChildren().setAll(err);
        }
        if (primaryStage != null) {
            primaryStage.setTitle(APP_TITLE_LOGIN);
            primaryStage.setWidth(LOGIN_WIDTH);
            primaryStage.setHeight(LOGIN_HEIGHT);
        }
    }

    private void routeAuthenticatedSession(ClientSession session) {
        String role = session.getRole();
        try {
            if (ROLE_OPERATOR.equalsIgnoreCase(role)) {
                FXMLLoader loader = new FXMLLoader(SecureVaultClient.class.getResource(OPERATOR_FXML));
                Parent view = loader.load();
                OperatorOrderController ctrl = loader.getController();
                ctrl.configureSession(
                        session.getUsername(),
                        new HybridOrderSubmissionGateway(transport, session),
                        () -> performLogout(session)
                );
                mountView(view, APP_TITLE_OPERATOR, OPERATOR_WIDTH, OPERATOR_HEIGHT);
                return;
            }
            if (ROLE_AUTHORIZER.equalsIgnoreCase(role)) {
                FXMLLoader loader = new FXMLLoader(SecureVaultClient.class.getResource(AUTHORIZER_FXML));
                Parent view = loader.load();
                AuthorizerController ctrl = loader.getController();
                ctrl.configureSession(
                        session.getUsername(),
                        new AuthorizerOrderGateway(transport, session),
                        () -> performLogout(session)
                );
                mountView(view, APP_TITLE_AUTHORIZER, WORKSPACE_WIDTH, WORKSPACE_HEIGHT);
                return;
            }
            if (ROLE_AUDITOR.equalsIgnoreCase(role)) {
                FXMLLoader loader = new FXMLLoader(SecureVaultClient.class.getResource(AUDITOR_FXML));
                Parent view = loader.load();
                AuditorController ctrl = loader.getController();
                ctrl.configureSession(
                        session.getUsername(),
                        new AuditGateway(transport, session),
                        () -> performLogout(session)
                );
                mountView(view, APP_TITLE_AUDITOR, WORKSPACE_WIDTH, WORKSPACE_HEIGHT);
                return;
            }
        } catch (IOException ex) {
            Label err = new Label("Error cargando vista del rol " + role + ": " + ex.getMessage());
            err.setWrapText(true);
            root.getChildren().setAll(err);
            return;
        }

        try {
            FXMLLoader loader = new FXMLLoader(SecureVaultClient.class.getResource(SHELL_FXML));
            Parent shellView = loader.load();
            AuthenticatedShellController ctrl = loader.getController();
            ctrl.configure(authService, session, () -> {
                this.activeSession = null;
                showLogin();
            });
            root.getChildren().setAll(shellView);
        } catch (IOException ex) {
            Label err = new Label("Error cargando vista de sesión: " + ex.getMessage());
            err.setWrapText(true);
            root.getChildren().setAll(err);
        }
    }

    private void mountView(Parent view, String title, int width, int height) {
        root.getChildren().setAll(view);
        primaryStage.setTitle(title);
        primaryStage.setWidth(width);
        primaryStage.setHeight(height);
    }

    private void performLogout(ClientSession session) {
        Task<Void> logoutTask = new Task<Void>() {
            @Override
            protected Void call() throws Exception {
                authService.logout(session);
                return null;
            }
        };
        logoutTask.setOnSucceeded(ev -> {
            this.activeSession = null;
            showLogin();
        });
        logoutTask.setOnFailed(ev -> {
            session.clear();
            this.activeSession = null;
            showLogin();
        });
        Thread worker = new Thread(logoutTask, "sv-session-logout");
        worker.setDaemon(true);
        worker.start();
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
