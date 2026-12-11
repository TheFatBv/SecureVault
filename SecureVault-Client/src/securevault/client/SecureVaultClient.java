package securevault.client;

import javafx.application.Application;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;

/**
 * JavaFX entry point for SecureVault-Client.
 */
public class SecureVaultClient extends Application {

    private static final String APP_TITLE = "SecureVault Client";
    private static final String PLACEHOLDER_TEXT = "SecureVault Client Shell";
    private static final int WINDOW_WIDTH = 480;
    private static final int WINDOW_HEIGHT = 320;

    @Override
    public void start(Stage primaryStage) {
        Label statusLabel = new Label(PLACEHOLDER_TEXT);
        StackPane root = new StackPane(statusLabel);

        Scene scene = new Scene(root, WINDOW_WIDTH, WINDOW_HEIGHT);
        primaryStage.setTitle(APP_TITLE);
        primaryStage.setScene(scene);
        primaryStage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
