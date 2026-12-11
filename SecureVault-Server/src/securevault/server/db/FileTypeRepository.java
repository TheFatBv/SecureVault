package securevault.server.db;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import securevault.server.domain.ValidatedAttachment.AllowedFileType;

/**
 * Read-only access to the {@code file_types} allowlist catalog (Magic Bytes validation).
 */
public final class FileTypeRepository {

    private static final String COL_FILE_TYPE_ID = "file_type_id";
    private static final String COL_MIME_TYPE = "mime_type";
    private static final String COL_EXTENSION = "extension";
    private static final String COL_MAGIC_BYTES_HEX = "magic_bytes_hex";

    private static final String SQL_FIND_ALL =
            "SELECT file_type_id, mime_type, extension, magic_bytes_hex "
            + "  FROM file_types ORDER BY file_type_id ASC";

    private static final int TYPE_ID_PDF = 1;
    private static final int TYPE_ID_PNG = 2;
    private static final int TYPE_ID_JPG = 3;
    private static final String MIME_PDF = "application/pdf";
    private static final String MIME_PNG = "image/png";
    private static final String MIME_JPG = "image/jpeg";
    private static final String EXT_PDF = "pdf";
    private static final String EXT_PNG = "png";
    private static final String EXT_JPG = "jpg";
    private static final String MAGIC_PDF = "25504446";
    private static final String MAGIC_PNG = "89504E470D0A1A0A";
    private static final String MAGIC_JPG = "FFD8FF";

    private final DatabaseConnectionFactory dbFactory;

    public FileTypeRepository(DatabaseConnectionFactory dbFactory) {
        this.dbFactory = dbFactory;
    }

    public List<AllowedFileType> findAll() throws SQLException {
        List<AllowedFileType> types = new ArrayList<>();
        try (Connection conn = dbFactory.getConnection();
             PreparedStatement ps = conn.prepareStatement(SQL_FIND_ALL);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                types.add(new AllowedFileType(
                        rs.getInt(COL_FILE_TYPE_ID),
                        rs.getString(COL_MIME_TYPE),
                        rs.getString(COL_EXTENSION),
                        rs.getString(COL_MAGIC_BYTES_HEX)
                ));
            }
        }
        return Collections.unmodifiableList(types);
    }

    /**
     * Returns the default allowlist matching {@code sql/03_seed_data.sql}
     * (used as fallback or in unit tests without a live DB).
     */
    public static List<AllowedFileType> defaultAllowlist() {
        return Collections.unmodifiableList(Arrays.asList(
                new AllowedFileType(TYPE_ID_PDF, MIME_PDF, EXT_PDF, MAGIC_PDF),
                new AllowedFileType(TYPE_ID_PNG, MIME_PNG, EXT_PNG, MAGIC_PNG),
                new AllowedFileType(TYPE_ID_JPG, MIME_JPG, EXT_JPG, MAGIC_JPG)
        ));
    }
}
