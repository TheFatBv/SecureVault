-- ============================================================================
-- SecureVault - Database Schema (MySQL 8.0+ / 9.5+)
-- File: 01_schema.sql
-- Purpose: Creates securevault_db with strict 1NF / 3FN / BCNF normalization
--          and defense-in-depth integrity constraints.
-- ============================================================================

CREATE DATABASE IF NOT EXISTS securevault_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE securevault_db;

-- ----------------------------------------------------------------------------
-- 1. roles: Isolated RBAC roles (OPERATOR, AUTHORIZER, AUDITOR)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS roles (
    role_id     TINYINT UNSIGNED NOT NULL AUTO_INCREMENT,
    name        VARCHAR(30)      NOT NULL,
    description VARCHAR(150)     NOT NULL,
    created_at  TIMESTAMP        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (role_id),
    UNIQUE KEY uq_roles_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 2. users: Preloaded user identity and RBAC assignment (read-only for app)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id    INT UNSIGNED     NOT NULL AUTO_INCREMENT,
    username   VARCHAR(50)      NOT NULL,
    first_name VARCHAR(60)      NOT NULL,
    last_name  VARCHAR(80)      NOT NULL,
    email      VARCHAR(120)     NOT NULL,
    role_id    TINYINT UNSIGNED NOT NULL,
    is_active  BOOLEAN          NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id),
    UNIQUE KEY uq_users_username (username),
    UNIQUE KEY uq_users_email (email),
    KEY idx_users_role (role_id),
    CONSTRAINT fk_users_role
        FOREIGN KEY (role_id) REFERENCES roles (role_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 3. user_credentials: 1:1 authentication, RSA public key & lockout state
--    Note: Dynamic email PIN/OTP codes and failed attempt counters live
--          strictly in server memory.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_credentials (
    user_id        INT UNSIGNED NOT NULL,
    password_hash  VARCHAR(128) NOT NULL,
    password_salt  VARCHAR(64)  NOT NULL,
    rsa_public_key TEXT         NOT NULL,
    locked_until   DATETIME     NULL,
    last_login_at  DATETIME     NULL,
    updated_at     TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id),
    CONSTRAINT fk_user_credentials_user
        FOREIGN KEY (user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. order_statuses: Normalized catalog of order lifecycle states
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS order_statuses (
    status_id   TINYINT UNSIGNED NOT NULL AUTO_INCREMENT,
    code        VARCHAR(20)      NOT NULL,
    description VARCHAR(120)     NOT NULL,
    PRIMARY KEY (status_id),
    UNIQUE KEY uq_order_statuses_code (code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 5. orders: Critical financial order requests (AES-256-GCM encrypted fields)
--    Each VARBINARY field stores [12-byte random IV || ciphertext || 16-byte tag]
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS orders (
    order_id              BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT,
    folio                 VARCHAR(36)      NOT NULL,
    requester_id          INT UNSIGNED     NOT NULL,
    status_id             TINYINT UNSIGNED NOT NULL,
    encrypted_amount      VARBINARY(256)   NOT NULL,
    encrypted_beneficiary VARBINARY(512)   NOT NULL,
    encrypted_description VARBINARY(2048)  NOT NULL,
    request_nonce         VARCHAR(64)      NOT NULL,
    request_timestamp_ms  BIGINT           NOT NULL,
    canonical_order_hash  CHAR(64)         NOT NULL,
    requester_signature   TEXT             NOT NULL,
    created_at            TIMESTAMP(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (order_id),
    UNIQUE KEY uq_orders_folio (folio),
    UNIQUE KEY uq_orders_request_nonce (request_nonce),
    KEY idx_orders_status_created (status_id, created_at),
    KEY idx_orders_requester (requester_id),
    CONSTRAINT fk_orders_requester
        FOREIGN KEY (requester_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_orders_status
        FOREIGN KEY (status_id) REFERENCES order_statuses (status_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 6. order_decisions: 1:0..1 immutable non-repudiation decision per order
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS order_decisions (
    order_id              BIGINT UNSIGNED NOT NULL,
    authorizer_id         INT UNSIGNED    NOT NULL,
    encrypted_comment     VARBINARY(1024) NULL,
    decision_nonce        VARCHAR(64)     NOT NULL,
    decision_timestamp_ms BIGINT          NOT NULL,
    authorizer_signature  TEXT            NOT NULL,
    decided_at            TIMESTAMP(3)    NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (order_id),
    UNIQUE KEY uq_order_decisions_nonce (decision_nonce),
    KEY idx_order_decisions_authorizer (authorizer_id),
    CONSTRAINT fk_order_decisions_order
        FOREIGN KEY (order_id) REFERENCES orders (order_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_order_decisions_authorizer
        FOREIGN KEY (authorizer_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 7. file_types: Allowlist catalog for attachment types (validated by Magic Bytes)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS file_types (
    file_type_id    TINYINT UNSIGNED NOT NULL AUTO_INCREMENT,
    mime_type       VARCHAR(50)      NOT NULL,
    extension       VARCHAR(10)      NOT NULL,
    magic_bytes_hex VARCHAR(24)      NOT NULL,
    PRIMARY KEY (file_type_id),
    UNIQUE KEY uq_file_types_mime (mime_type),
    UNIQUE KEY uq_file_types_ext (extension)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 8. order_files: 1..3 encrypted supporting documents stored as LONGBLOB
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS order_files (
    file_id            BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT,
    order_id           BIGINT UNSIGNED  NOT NULL,
    file_index         TINYINT UNSIGNED NOT NULL,
    file_type_id       TINYINT UNSIGNED NOT NULL,
    encrypted_filename VARBINARY(512)   NOT NULL,
    size_bytes         INT UNSIGNED     NOT NULL,
    sha256_hash        CHAR(64)         NOT NULL,
    encrypted_content  LONGBLOB         NOT NULL,
    created_at         TIMESTAMP(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (file_id),
    UNIQUE KEY uq_order_files_index (order_id, file_index),
    CONSTRAINT chk_order_files_index
        CHECK (file_index BETWEEN 1 AND 3),
    CONSTRAINT chk_order_files_size
        CHECK (size_bytes > 0 AND size_bytes <= 10485760),
    CONSTRAINT fk_order_files_order
        FOREIGN KEY (order_id) REFERENCES orders (order_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_order_files_type
        FOREIGN KEY (file_type_id) REFERENCES file_types (file_type_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 9. revoked_tokens: Blacklist for invalidated access tokens before TTL expiry
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti        VARCHAR(64)  NOT NULL,
    user_id    INT UNSIGNED NOT NULL,
    reason     VARCHAR(100) NOT NULL,
    expires_at DATETIME     NOT NULL,
    revoked_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (jti),
    KEY idx_revoked_tokens_expires (expires_at),
    KEY idx_revoked_tokens_user (user_id),
    CONSTRAINT fk_revoked_tokens_user
        FOREIGN KEY (user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 10. event_types: Normalized catalog of forensic security audit events
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS event_types (
    event_type_id SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
    code          VARCHAR(50)       NOT NULL,
    category      ENUM('SYSTEM', 'AUTH', 'ORDER', 'SECURITY', 'AUDIT') NOT NULL,
    severity      ENUM('INFO', 'WARN', 'CRITICAL') NOT NULL,
    description   VARCHAR(150)      NOT NULL,
    PRIMARY KEY (event_type_id),
    UNIQUE KEY uq_event_types_code (code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 11. security_audit_log: Append-only SHA-256 hash-chained forensic log
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_audit_log (
    event_id      BIGINT UNSIGNED   NOT NULL,
    timestamp_ms  BIGINT            NOT NULL,
    user_id       INT UNSIGNED      NULL,
    event_type_id SMALLINT UNSIGNED NOT NULL,
    result        ENUM('SUCCESS', 'DENIED', 'ALERT') NOT NULL,
    source_ip     VARCHAR(45)       NOT NULL,
    details       TEXT              NOT NULL,
    order_id      BIGINT UNSIGNED   NULL,
    previous_hash CHAR(64)          NOT NULL,
    current_hash  CHAR(64)          NOT NULL,
    PRIMARY KEY (event_id),
    UNIQUE KEY uq_audit_previous_hash (previous_hash),
    KEY idx_audit_timestamp (timestamp_ms),
    KEY idx_audit_event_type (event_type_id),
    KEY idx_audit_user (user_id),
    KEY idx_audit_order (order_id),
    CONSTRAINT chk_audit_event_id
        CHECK (event_id >= 1),
    CONSTRAINT fk_audit_user
        FOREIGN KEY (user_id) REFERENCES users (user_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_audit_event_type
        FOREIGN KEY (event_type_id) REFERENCES event_types (event_type_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_audit_order
        FOREIGN KEY (order_id) REFERENCES orders (order_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- Trigger: DB-level Segregation of Duties & RBAC enforcement on order_decisions
-- ----------------------------------------------------------------------------
DELIMITER //

DROP TRIGGER IF EXISTS trg_order_decision_segregation //

CREATE TRIGGER trg_order_decision_segregation
BEFORE INSERT ON order_decisions
FOR EACH ROW
BEGIN
    DECLARE v_requester_id INT UNSIGNED;
    DECLARE v_status_code  VARCHAR(20);
    DECLARE v_auth_role    VARCHAR(30);
    DECLARE v_auth_active  BOOLEAN;

    SELECT o.requester_id, s.code
      INTO v_requester_id, v_status_code
      FROM orders o
      INNER JOIN order_statuses s ON o.status_id = s.status_id
     WHERE o.order_id = NEW.order_id;

    IF v_requester_id IS NULL THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Target order does not exist';
    END IF;

    IF NEW.authorizer_id = v_requester_id THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Segregation of Duties violation: authorizer cannot decide own order';
    END IF;

    IF v_status_code <> 'PENDING' THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'Order already decided: only PENDING orders can receive a decision';
    END IF;

    SELECT r.name, u.is_active
      INTO v_auth_role, v_auth_active
      FROM users u
      INNER JOIN roles r ON u.role_id = r.role_id
     WHERE u.user_id = NEW.authorizer_id;

    IF v_auth_role IS NULL OR v_auth_role <> 'AUTHORIZER' OR v_auth_active = FALSE THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'RBAC violation: only an active AUTHORIZER user can record a decision';
    END IF;
END //

DELIMITER ;
