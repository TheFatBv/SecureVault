-- ============================================================================
-- SecureVault - Least-Privilege JDBC User Setup
-- File: 02_least_privilege_user.sql
--
-- SECURITY NOTICE (Zero Hardcoded Secrets):
--   Before executing locally, replace 'REPLACE_WITH_LOCAL_STRONG_PASSWORD'
--   with a strong local password (and export it as SV_DB_PASS for
--   SecureVault-Server). NEVER commit real passwords to GitHub.
-- ============================================================================

USE securevault_db;

CREATE USER IF NOT EXISTS 'sv_core_app'@'localhost'
    IDENTIFIED BY 'REPLACE_WITH_LOCAL_STRONG_PASSWORD';

-- Optional stricter TLS enforcement (test JDK 8u202 <-> MySQL 9.5 TLS handshake first):
-- ALTER USER 'sv_core_app'@'localhost' REQUIRE SSL;

REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'sv_core_app'@'localhost';

-- 1. Static catalogs & preloaded user identity: read-only (SELECT)
--    Prevents any app/SQL bug from altering roles, emails, or allowed statuses/types.
GRANT SELECT ON securevault_db.roles          TO 'sv_core_app'@'localhost';
GRANT SELECT ON securevault_db.users          TO 'sv_core_app'@'localhost';
GRANT SELECT ON securevault_db.order_statuses TO 'sv_core_app'@'localhost';
GRANT SELECT ON securevault_db.file_types     TO 'sv_core_app'@'localhost';
GRANT SELECT ON securevault_db.event_types    TO 'sv_core_app'@'localhost';

-- 2. Credentials & lockout state: SELECT and UPDATE only (no INSERT/DELETE)
GRANT SELECT, UPDATE ON securevault_db.user_credentials TO 'sv_core_app'@'localhost';

-- 3. Mutable operational tables: SELECT, INSERT, UPDATE only (no DELETE/DROP/ALTER)
GRANT SELECT, INSERT, UPDATE ON securevault_db.orders         TO 'sv_core_app'@'localhost';
GRANT SELECT, INSERT, UPDATE ON securevault_db.revoked_tokens TO 'sv_core_app'@'localhost';

-- 4. Cryptographically signed operational records: SELECT and INSERT only (immutable)
GRANT SELECT, INSERT ON securevault_db.order_decisions TO 'sv_core_app'@'localhost';
GRANT SELECT, INSERT ON securevault_db.order_files     TO 'sv_core_app'@'localhost';

-- 5. Forensic audit log: strictly APPEND-ONLY (SELECT and INSERT; NO UPDATE, NO DELETE)
GRANT SELECT, INSERT ON securevault_db.security_audit_log TO 'sv_core_app'@'localhost';

FLUSH PRIVILEGES;
