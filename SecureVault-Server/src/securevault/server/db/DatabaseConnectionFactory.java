package securevault.server.db;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Arrays;
import securevault.common.security.ReadOnceChars;

/**
 * JDBC connection factory for MySQL using the least-privilege database user ({@code sv_core_app}).
 */
public final class DatabaseConnectionFactory implements AutoCloseable {

    private static final int LOGIN_TIMEOUT_SEC = 5;
    private static final char WIPE_CHAR = '\0';
    private static final String ERR_FACTORY_CLOSED = "DatabaseConnectionFactory is already closed.";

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
        // DriverManager requires String; never stored as a persistent field.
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
