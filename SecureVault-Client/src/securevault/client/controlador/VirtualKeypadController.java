package securevault.client.controlador;

import java.net.URL;
import java.security.SecureRandom;
import java.util.ResourceBundle;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
import javafx.scene.control.Button;
import javafx.scene.layout.HBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import securevault.client.security.SecurePinBuffer;
import securevault.common.security.ReadOnceChars;

/**
 * FXML controller for the anti-keylogger on-screen Virtual Keypad (6..8 digit MFA PIN/OTP).
 * Digits are shuffled via Fisher-Yates using {@link SecureRandom} and held strictly in
 * {@link SecurePinBuffer} (never concatenated into {@link String}).
 */
public class VirtualKeypadController implements Initializable {

    public static final int DEFAULT_MIN_DIGITS = 6;
    public static final int DEFAULT_MAX_DIGITS = 8;

    private static final int DIGIT_COUNT = 10;
    private static final double DOT_RADIUS = 7.0;
    private static final String COLOR_FILLED = "#1B4F72";
    private static final String COLOR_MIN_STROKE = "#5D6D7E";
    private static final String COLOR_OPT_STROKE = "#BDC3C7";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    @FXML
    private HBox indicatorBox;
    @FXML
    private Button btnDigit0;
    @FXML
    private Button btnDigit1;
    @FXML
    private Button btnDigit2;
    @FXML
    private Button btnDigit3;
    @FXML
    private Button btnDigit4;
    @FXML
    private Button btnDigit5;
    @FXML
    private Button btnDigit6;
    @FXML
    private Button btnDigit7;
    @FXML
    private Button btnDigit8;
    @FXML
    private Button btnDigit9;

    private Button[] digitButtons;
    private SecurePinBuffer pinBuffer;
    private Circle[] indicators;
    private Runnable onLengthChanged;

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        this.digitButtons = new Button[]{
            btnDigit0, btnDigit1, btnDigit2, btnDigit3, btnDigit4,
            btnDigit5, btnDigit6, btnDigit7, btnDigit8, btnDigit9
        };
        configure(DEFAULT_MIN_DIGITS, DEFAULT_MAX_DIGITS, null);
    }

    public void configure(int minDigits, int maxDigits, Runnable onLengthChanged) {
        this.pinBuffer = new SecurePinBuffer(minDigits, maxDigits);
        this.indicators = new Circle[maxDigits];
        this.onLengthChanged = onLengthChanged;
        indicatorBox.getChildren().clear();
        for (int i = 0; i < maxDigits; i++) {
            Circle dot = new Circle(DOT_RADIUS);
            indicators[i] = dot;
            indicatorBox.getChildren().add(dot);
        }
        resetAndShuffle();
    }

    public void setOnLengthChanged(Runnable onLengthChanged) {
        this.onLengthChanged = onLengthChanged;
    }

    @FXML
    private void handleDigitAction(ActionEvent event) {
        Object source = event.getSource();
        if (source instanceof Button) {
            Object ud = ((Button) source).getUserData();
            if (ud instanceof Character) {
                appendDigit(((Character) ud).charValue());
            }
        }
    }

    @FXML
    private void handleClear(ActionEvent event) {
        clearDigits();
    }

    @FXML
    private void handleBackspace(ActionEvent event) {
        backspace();
    }

    public void resetAndShuffle() {
        clearDigits();
        char[] digits = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9'};
        for (int i = digits.length - 1; i > 0; i--) {
            int j = SECURE_RANDOM.nextInt(i + 1);
            char tmp = digits[i];
            digits[i] = digits[j];
            digits[j] = tmp;
        }
        for (int i = 0; i < DIGIT_COUNT; i++) {
            digitButtons[i].setText(String.valueOf(digits[i]));
            digitButtons[i].setUserData(Character.valueOf(digits[i]));
        }
    }

    public void clearDigits() {
        pinBuffer.clear();
        refreshIndicators();
    }

    public boolean isReadyToSubmit() {
        return pinBuffer != null && pinBuffer.isReady();
    }

    public int getCurrentLength() {
        return pinBuffer == null ? 0 : pinBuffer.getLength();
    }

    public ReadOnceChars consumeAsReadOnceChars() {
        ReadOnceChars result = pinBuffer.consumeAsReadOnceChars();
        refreshIndicators();
        return result;
    }

    private void appendDigit(char digit) {
        if (pinBuffer.appendDigit(digit)) {
            refreshIndicators();
        }
    }

    private void backspace() {
        if (pinBuffer.backspace()) {
            refreshIndicators();
        }
    }

    private void refreshIndicators() {
        int currentLength = pinBuffer.getLength();
        int minDigits = pinBuffer.getMinDigits();
        int maxDigits = pinBuffer.getMaxDigits();
        for (int i = 0; i < maxDigits; i++) {
            if (i < currentLength) {
                indicators[i].setFill(Color.web(COLOR_FILLED));
                indicators[i].setStroke(Color.web(COLOR_FILLED));
            } else {
                indicators[i].setFill(Color.TRANSPARENT);
                indicators[i].setStroke(Color.web(i < minDigits ? COLOR_MIN_STROKE : COLOR_OPT_STROKE));
            }
        }
        if (onLengthChanged != null) {
            onLengthChanged.run();
        }
    }
}
