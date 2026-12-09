-- ============================================================================
-- SecureVault - Initial Catalogs, Temporary Seed Users & Genesis Audit Log
-- File: 03_seed_data.sql
--
-- NOTE:
--   User password hashes, salts, and RSA public keys below are TEMPORARY
--   placeholders for Day 1 setup. They will be replaced in Day 2 using the
--   JDK 8 crypto utilities (PBKDF2WithHmacSHA256 + RSA-2048 .p12 generation).
--   NO plaintext passwords are stored in this repository.
-- ============================================================================

USE securevault_db;

-- ----------------------------------------------------------------------------
-- 1. Roles
-- ----------------------------------------------------------------------------
INSERT INTO roles (role_id, name, description)
VALUES
    (1, 'OPERATOR',   'Creates and digitally signs critical financial orders with supporting files.'),
    (2, 'AUTHORIZER', 'Reviews pending orders, validates requester signature, and issues MFA-signed decisions.'),
    (3, 'AUDITOR',    'Reads forensic audit logs and runs automated SHA-256 hash-chain anti-tampering verification.')
ON DUPLICATE KEY UPDATE
    description = VALUES(description);

-- ----------------------------------------------------------------------------
-- 2. Order Statuses
-- ----------------------------------------------------------------------------
INSERT INTO order_statuses (status_id, code, description)
VALUES
    (1, 'PENDING',    'Order created and signed by Operator; awaiting Authorizer review.'),
    (2, 'AUTHORIZED', 'Order verified and approved by Authorizer with MFA and RSA signature.'),
    (3, 'REJECTED',   'Order verified and rejected by Authorizer with MFA and RSA signature.')
ON DUPLICATE KEY UPDATE
    description = VALUES(description);

-- ----------------------------------------------------------------------------
-- 3. Allowed File Types (validated via Magic Bytes in SecureVault-Server)
-- ----------------------------------------------------------------------------
INSERT INTO file_types (file_type_id, mime_type, extension, magic_bytes_hex)
VALUES
    (1, 'application/pdf', 'pdf', '25504446'),
    (2, 'image/png',       'png', '89504E470D0A1A0A'),
    (3, 'image/jpeg',      'jpg', 'FFD8FF')
ON DUPLICATE KEY UPDATE
    magic_bytes_hex = VALUES(magic_bytes_hex);

-- ----------------------------------------------------------------------------
-- 4. Security Audit Event Types
-- ----------------------------------------------------------------------------
INSERT INTO event_types (event_type_id, code, category, severity, description)
VALUES
    (1,  'SYSTEM_GENESIS',     'SYSTEM',   'INFO',     'Database schema and genesis audit chain entry initialized.'),
    (2,  'LOGIN_SUCCESS',      'AUTH',     'INFO',     'User authenticated with password and email MFA PIN.'),
    (3,  'LOGIN_FAILED',       'AUTH',     'WARN',     'Authentication failed due to invalid credentials.'),
    (4,  'ACCOUNT_LOCKED',     'AUTH',     'CRITICAL', 'Account temporarily locked after repeated failed attempts.'),
    (5,  'MFA_SENT',           'AUTH',     'INFO',     'One-time MFA PIN generated in memory and sent via email.'),
    (6,  'MFA_FAILED',         'AUTH',     'WARN',     'Invalid or expired one-time MFA PIN submitted.'),
    (7,  'LOGOUT',             'AUTH',     'INFO',     'User session terminated and token revoked.'),
    (8,  'TOKEN_REVOKED',      'SECURITY', 'WARN',     'Access token explicitly added to revocation blacklist.'),
    (9,  'TOKEN_INVALID',      'SECURITY', 'CRITICAL', 'Tampered, expired, or revoked access token rejected.'),
    (10, 'HMAC_INVALID',       'SECURITY', 'CRITICAL', 'Proxy-to-Core M2M HMAC-SHA256 verification failed.'),
    (11, 'ORDER_CREATED',      'ORDER',    'INFO',     'Critical order created, signed, encrypted at rest, and stored.'),
    (12, 'ORDER_AUTHORIZED',   'ORDER',    'INFO',     'Pending order authorized with MFA and RSA non-repudiation signature.'),
    (13, 'ORDER_REJECTED',     'ORDER',    'INFO',     'Pending order rejected with MFA and RSA non-repudiation signature.'),
    (14, 'SIGNATURE_INVALID',  'SECURITY', 'CRITICAL', 'SHA256withRSA digital signature verification failed.'),
    (15, 'SOD_VIOLATION',      'SECURITY', 'CRITICAL', 'Segregation of Duties violation attempt blocked.'),
    (16, 'AUDIT_VERIFIED',     'AUDIT',    'INFO',     'Automated SHA-256 hash-chain audit completed with no tampering.'),
    (17, 'TAMPERING_DETECTED', 'AUDIT',    'CRITICAL', 'SHA-256 hash-chain mismatch detected in security_audit_log.')
ON DUPLICATE KEY UPDATE
    category    = VALUES(category),
    severity    = VALUES(severity),
    description = VALUES(description);

-- ----------------------------------------------------------------------------
-- 5. Base Preloaded Users (3 isolated roles)
-- ----------------------------------------------------------------------------
INSERT INTO users (user_id, username, first_name, last_name, email, role_id, is_active)
VALUES
    (1, 'operator1',   'Carlos', 'Operador',    'operator1@securevault.local',   1, TRUE),
    (2, 'authorizer1', 'Ana',    'Autorizadora', 'authorizer1@securevault.local', 2, TRUE),
    (3, 'auditor1',    'Luis',   'Auditor',     'auditor1@securevault.local',    3, TRUE)
ON DUPLICATE KEY UPDATE
    first_name = VALUES(first_name),
    last_name  = VALUES(last_name),
    email      = VALUES(email),
    role_id    = VALUES(role_id),
    is_active  = VALUES(is_active);

-- Temporary Day-1 placeholders (replaced in Day 2 by real PBKDF2WithHmacSHA256 + RSA-2048 keys)
INSERT INTO user_credentials (user_id, password_hash, password_salt, rsa_public_key)
VALUES
    (1, 'TEMP_PBKDF2_HASH_REPLACE_DAY2_OPERATOR1',   'TEMP_SALT_REPLACE_DAY2_OPERATOR1',   'TEMP_RSA2048_PUBKEY_REPLACE_DAY2_OPERATOR1'),
    (2, 'TEMP_PBKDF2_HASH_REPLACE_DAY2_AUTHORIZER1', 'TEMP_SALT_REPLACE_DAY2_AUTHORIZER1', 'TEMP_RSA2048_PUBKEY_REPLACE_DAY2_AUTHORIZER1'),
    (3, 'TEMP_PBKDF2_HASH_REPLACE_DAY2_AUDITOR1',    'TEMP_SALT_REPLACE_DAY2_AUDITOR1',    'TEMP_RSA2048_PUBKEY_REPLACE_DAY2_AUDITOR1')
ON DUPLICATE KEY UPDATE
    password_hash  = VALUES(password_hash),
    password_salt  = VALUES(password_salt),
    rsa_public_key = VALUES(rsa_public_key);

-- ----------------------------------------------------------------------------
-- 6. Genesis Record in security_audit_log (deterministic SHA-256 hash chain)
--    Canonical formula (must match SecureVault-Server AuditService):
--    SHA256(CONCAT_WS('|', event_id, timestamp_ms, COALESCE(user_id,'NULL'),
--           event_type_id, result, source_ip, details, COALESCE(order_id,'NULL'),
--           previous_hash))
-- ----------------------------------------------------------------------------
INSERT IGNORE INTO security_audit_log (
    event_id,
    timestamp_ms,
    user_id,
    event_type_id,
    result,
    source_ip,
    details,
    order_id,
    previous_hash,
    current_hash
)
VALUES (
    1,
    1765238400000,
    NULL,
    1,
    'SUCCESS',
    '127.0.0.1',
    'SecureVault database schema and genesis audit chain initialized',
    NULL,
    REPEAT('0', 64),
    LOWER(SHA2(CONCAT_WS('|',
        1,
        1765238400000,
        'NULL',
        1,
        'SUCCESS',
        '127.0.0.1',
        'SecureVault database schema and genesis audit chain initialized',
        'NULL',
        REPEAT('0', 64)
    ), 256))
);
