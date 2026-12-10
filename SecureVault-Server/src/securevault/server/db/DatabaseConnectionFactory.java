package securevault.server.db;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Arrays;
import securevault.common.security.ReadOnceChars;

/**
 * Fábrica de conexiones JDBC para MySQL usando el usuario de menor privilegio (sv_core_app).
 */
public final class DatabaseConnectionFactory implements AutoCloseable {

    private static final int LOGIN_TIMEOUT_SEC = 5;
    private static final char WIPE_CHAR = '\0';
    private static final String ERR_FACTORY_CLOSED = "DatabaseConnectionFactory ya fue cerrado.";

    private final String url;
    private final String user;
    private final char[] password;
    private volatile boolean closed;

    public DatabaseConnectionFactory(String url, String user, ReadOnceChars passwordContainer) {
        this.url = url;
        this.user = user;
        this.password = passwordContainer.consume();
        this.closed = false;
        DriverManager.setLoginTimeout(LOGIN_TIMEOUT_SEC);
    }

    public Connection getConnection() throws SQLException {
        if (closed) {
            throw new IllegalStateException(ERR_FACTORY_CLOSED);
        }
        // DriverManager exige String; no se almacena como atributo persistente.
        return DriverManager.getConnection(url, user, new String(password));
    }

    @Override
    public void close() {
        if (!closed) {
            Arrays.fill(password, WIPE_CHAR);
            closed = true;
        }
    }
}
