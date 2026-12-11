package securevault.client.ui;

import java.security.SecureRandom;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import securevault.client.security.SecurePinBuffer;
import securevault.common.security.ReadOnceChars;

/**
 * Anti-keylogger on-screen Virtual Keypad for 6..8 digit MFA PIN/OTP input.
 * Digits are randomized (shuffled) on reset and stored strictly in {@link SecurePinBuffer}.
 */
public final class VirtualKeypadPane extends VBox {

    public static final int DEFAULT_MIN_DIGITS = 6;
    public static final int DEFAULT_MAX_DIGITS = 8;

    private static final int DIGIT_COUNT = 10;
    private static final double DOT_RADIUS = 7.0;
    private static final double BUTTON_WIDTH = 74.0;
    private static final double BUTTON_HEIGHT = 42.0;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final SecurePinBuffer pinBuffer;
    private final Circle[] indicators;
    private final Button[] digitButtons = new Button[DIGIT_COUNT];
    private final Runnable onLengthChanged;

    public VirtualKeypadPane(Runnable onLengthChanged) {
        this(DEFAULT_MIN_DIGITS, DEFAULT_MAX_DIGITS, onLengthChanged);
    }

    public VirtualKeypadPane(int minDigits, int maxDigits, Runnable onLengthChanged) {
        this.pinBuffer = new SecurePinBuffer(minDigits, maxDigits);
        this.indicators = new Circle[maxDigits];
        this.onLengthChanged = onLengthChanged;

        setSpacing(12);
        setAlignment(Pos.CENTER);
        setPadding(new Insets(10));

        HBox indicatorBox = new HBox(10);
        indicatorBox.setAlignment(Pos.CENTER);
        for (int i = 0; i < maxDigits; i++) {
            Circle dot = new Circle(DOT_RADIUS);
            indicators[i] = dot;
            indicatorBox.getChildren().add(dot);
        }

        GridPane grid = new GridPane();
        grid.setHgap(8);
        grid.setVgap(8);
        grid.setAlignment(Pos.CENTER);

        for (int i = 0; i < 9; i++) {
            Button btn = createDigitButton();
            digitButtons[i] = btn;
            grid.add(btn, i % 3, i / 3);
        }

        Button clearBtn = new Button("Limpiar");
        clearBtn.setPrefSize(BUTTON_WIDTH, BUTTON_HEIGHT);
        clearBtn.setFocusTraversable(false);
        clearBtn.setOnAction(e -> clearDigits());

        Button lastDigitBtn = createDigitButton();
        digitButtons[9] = lastDigitBtn;

        Button backBtn = new Button("Borrar");
        backBtn.setPrefSize(BUTTON_WIDTH, BUTTON_HEIGHT);
        backBtn.setFocusTraversable(false);
        backBtn.setOnAction(e -> backspace());

        grid.add(clearBtn, 0, 3);
        grid.add(lastDigitBtn, 1, 3);
        grid.add(backBtn, 2, 3);

        getChildren().addAll(indicatorBox, grid);
        resetAndShuffle();
    }

    private Button createDigitButton() {
        Button btn = new Button();
        btn.setPrefSize(BUTTON_WIDTH, BUTTON_HEIGHT);
        btn.setFocusTraversable(false);
        btn.setStyle("-fx-font-size: 15px; -fx-font-weight: bold;");
        btn.setOnAction(e -> {
            Object ud = btn.getUserData();
            if (ud instanceof Character) {
                appendDigit(((Character) ud).charValue());
            }
        });
        return btn;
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
        return pinBuffer.isReady();
    }

    public int getCurrentLength() {
        return pinBuffer.getLength();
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
                indicators[i].setFill(Color.web("#1B4F72"));
                indicators[i].setStroke(Color.web("#1B4F72"));
            } else {
                indicators[i].setFill(Color.TRANSPARENT);
                indicators[i].setStroke(i < minDigits ? Color.web("#5D6D7E") : Color.web("#BDC3C7"));
            }
        }
        if (onLengthChanged != null) {
            onLengthChanged.run();
        }
    }
}
