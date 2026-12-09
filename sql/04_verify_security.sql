-- ============================================================================
-- SecureVault - Database Security & Integrity Verification Script
-- File: 04_verify_security.sql
-- Purpose: Non-destructive checks for schema, constraints, grants, and
--          genesis hash chain integrity.
-- ============================================================================

USE securevault_db;

-- 1. Verify all 11 normalized tables exist
SELECT table_name, engine, table_collation
  FROM information_schema.tables
 WHERE table_schema = 'securevault_db'
 ORDER BY table_name;

-- 2. Verify CHECK constraints and triggers
SELECT constraint_name, table_name
  FROM information_schema.table_constraints
 WHERE constraint_schema = 'securevault_db'
   AND constraint_type = 'CHECK'
 ORDER BY table_name, constraint_name;

SELECT trigger_name, event_manipulation, event_object_table
  FROM information_schema.triggers
 WHERE trigger_schema = 'securevault_db';

-- 3. Verify least-privilege grants for the JDBC application user
SHOW GRANTS FOR 'sv_core_app'@'localhost';

-- 4. Verify seeded users, roles, and credentials linkage
SELECT u.user_id, u.username, u.first_name, u.last_name, u.email,
       r.name AS role_name, u.is_active,
       (uc.user_id IS NOT NULL) AS has_credentials_row
  FROM users u
  INNER JOIN roles r ON u.role_id = r.role_id
  LEFT JOIN user_credentials uc ON u.user_id = uc.user_id
 ORDER BY u.user_id;

-- 5. Verify genesis event hash integrity in security_audit_log
SELECT event_id,
       previous_hash,
       current_hash,
       LOWER(SHA2(CONCAT_WS('|',
           event_id,
           timestamp_ms,
           COALESCE(user_id, 'NULL'),
           event_type_id,
           result,
           source_ip,
           details,
           COALESCE(order_id, 'NULL'),
           previous_hash
       ), 256)) AS recomputed_hash,
       (current_hash = LOWER(SHA2(CONCAT_WS('|',
           event_id,
           timestamp_ms,
           COALESCE(user_id, 'NULL'),
           event_type_id,
           result,
           source_ip,
           details,
           COALESCE(order_id, 'NULL'),
           previous_hash
       ), 256))) AS is_genesis_hash_valid
  FROM security_audit_log
 WHERE event_id = 1;

-- ============================================================================
-- MANUAL NEGATIVE TESTS (Run connected as 'sv_core_app'@'localhost')
-- Each command below MUST fail with ERROR 1142 (42000) command denied:
--
--   UPDATE securevault_db.security_audit_log SET details = 'tampered' WHERE event_id = 1;
--   DELETE FROM securevault_db.security_audit_log WHERE event_id = 1;
--   DELETE FROM securevault_db.orders WHERE order_id = 1;
--   UPDATE securevault_db.users SET role_id = 2 WHERE username = 'operator1';
--   UPDATE securevault_db.roles SET name = 'ADMIN' WHERE role_id = 1;
-- ============================================================================
