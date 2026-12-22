package securevault.client;

import java.io.IOException;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

/**
 * Standalone controlled pentesting harness modeled after {@code EjemploJWTFX}.
 * Kept intentionally unreferenced from {@link SecureVaultClient} and MUST be excluded
 * from production deployments.
 */
public class ClienteMaliciosoApp extends Application {

    private static final String FXML_PATH = "/securevault/client/vista/ClienteMalicioso.fxml";
    private static final String WINDOW_TITLE = "SecureVault — Cliente Malicioso (Simulación de Ataque)";

    @Override
    public void start(Stage primaryStage) throws IOException {
        Parent root = FXMLLoader.load(ClienteMaliciosoApp.class.getResource(FXML_PATH));
        Scene scene = new Scene(root);
        primaryStage.setTitle(WINDOW_TITLE);
        primaryStage.setScene(scene);
        primaryStage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
