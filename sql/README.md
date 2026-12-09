# Base de Datos SecureVault (`securevault_db`)

Este directorio contiene los scripts SQL de creación, endurecimiento por menor privilegio, datos semilla y verificación de la base de datos de **SecureVault** en **MySQL 8.0+ / 9.5+** (motor `InnoDB`, `utf8mb4_unicode_ci`).

---

## 1. Orden de Ejecución y Uso Seguro

Ejecutar los scripts en estricto orden secuencial con un usuario administrador de MySQL (por ejemplo `root`):

1. `01_schema.sql` — Crea la base de datos `securevault_db`, las **11 tablas normalizadas**, restricciones `CHECK`, llaves foráneas (`ON DELETE RESTRICT`) y el trigger `trg_order_decision_segregation`.
2. `02_least_privilege_user.sql` — Crea el usuario JDBC `'sv_core_app'@'localhost'` con permisos mínimos diferenciados por tabla.
   > **Importante (Cero Secretos en GitHub):** Antes de ejecutar `02_least_privilege_user.sql`, reemplaza `'REPLACE_WITH_LOCAL_STRONG_PASSWORD'` únicamente en tu entorno local por una contraseña fuerte que coincida con tu variable de entorno `SV_DB_PASS`. **No subas contraseñas reales al repositorio.**
3. `03_seed_data.sql` — Inserta los catálogos base, los 3 usuarios iniciales (`operator1`, `authorizer1`, `auditor1`) con marcadores temporales (a reemplazar en el Día 2 con `PBKDF2WithHmacSHA256` y llaves RSA-2048 reales) y el registro génesis `event_id = 1` en `security_audit_log`.
4. `04_verify_security.sql` — Verifica tablas, restricciones, privilegios y validez del hash SHA-256 del registro génesis. Incluye al final las pruebas negativas para validar que `'sv_core_app'@'localhost'` tiene bloqueados `UPDATE`/`DELETE` en bitácora y `DELETE` en tablas operativas.

Variables de entorno esperadas por `SecureVault-Server`:
- `SV_DB_URL` (ej. `jdbc:mysql://localhost:3306/securevault_db?useSSL=true&allowPublicKeyRetrieval=true&serverTimezone=UTC`)
- `SV_DB_USER` (`sv_core_app`)
- `SV_DB_PASS` (contraseña local asignada al ejecutar `02_least_privilege_user.sql`)

---

## 2. ¿Por qué existen 11 tablas en lugar de solo las 5 requeridas?

La especificación del proyecto establece **5 tablas mínimas requeridas** (*"Tablas mínimas requeridas: `usuarios`, `roles`, `ordenes`, `tokens_revocados` y `bitacora_seguridad`"*), no un límite máximo. Al aplicar **normalización estricta (1FN / 3FN / BCNF)**, soporte para documentos adjuntos y **aislamiento de seguridad por menor privilegio**, el modelo evoluciona de una versión inicial de 6 tablas a **11 tablas** en inglés:

| Tabla mínima en especificación | Tabla(s) en el esquema final | Motivo de la evolución |
| :--- | :--- | :--- |
| `roles` | `roles` | Catálogo de roles aislados (`OPERATOR`, `AUTHORIZER`, `AUDITOR`). |
| `usuarios` | `users` + `user_credentials` | Separación 1:1 entre perfil/identidad y credenciales/llaves/bloqueo. |
| `ordenes` | `orders` + `order_statuses` + `order_decisions` | Catálogo de estados y extracción del dictamen 1:0..1 fuera de `orders`. |
| *(documentos de respaldo)* | `order_files` + `file_types` | Cumplimiento de 1FN para 1..3 adjuntos cifrados y *allowlist* de MIME/Magic Bytes. |
| `tokens_revocados` | `revoked_tokens` | Lista negra por `jti` (sin columnas redundantes). |
| `bitacora_seguridad` | `security_audit_log` + `event_types` | Catálogo de eventos + bitácora inmutable en 3FN con *Hash-Chaining* SHA-256. |

### Justificación detallada de cada separación

1. **`users` + `user_credentials` (Identidad vs. Autenticación):**
   - Aunque en 1:1 no rompe 3FN formal, mezclar nombre/correo/rol con `password_hash`, `password_salt`, `rsa_public_key` y `locked_until` acopla consultas de negocio con secretos y estado de sesión.
   - Al separarlos, `'sv_core_app'@'localhost'` recibe **solo `SELECT`** en `users` (imposible alterar roles, correos o estado activo desde un bug de la aplicación) y **`SELECT, UPDATE`** únicamente en `user_credentials` (para actualizar `locked_until` y `last_login_at`).
   - En `users` se separó el nombre en `first_name` y `last_name` (**1FN**), y se eliminó cualquier atributo derivado como el fingerprint de la llave pública (**3FN**).

2. **`orders` + `order_decisions` + `order_statuses`:**
   - Mientras una orden está `PENDING`, las 5 columnas de autorización (`authorizer_id`, `encrypted_comment`, `decision_nonce`, `decision_timestamp_ms`, `authorizer_signature`) permanecían en `NULL`. Extraerlas a `order_decisions` (relación `1` a `0..1`) limpia `orders`, evita duplicar el estado (que vive únicamente en `orders.status_id`) y permite que `order_decisions` tenga **únicamente `SELECT, INSERT`** (una vez firmado el dictamen con `SHA256withRSA`, no puede sobrescribirse).
   - La **Segregación de Funciones** se valida en `SecureVault-Server` y se refuerza en el motor MySQL mediante el trigger `trg_order_decision_segregation` (`BEFORE INSERT ON order_decisions`), que bloquea dictaminar órdenes propias, órdenes ya dictaminadas o dictámenes emitidos por usuarios sin rol `AUTHORIZER` activo.

3. **`order_files` + `file_types`:**
   - Evita grupos repetitivos (`file1..file3`) en `orders` (**1FN**) y restringe mediante clave foránea los tipos permitidos (`pdf`, `png`, `jpg`) validados por *Magic Bytes*.

4. **`security_audit_log` + `event_types`:**
   - Se eliminaron columnas redundantes o con dependencias transitivas (`username_actor`, `rol_actor`, `secuencia`) y se enlazó `order_id` como clave foránea real hacia `orders`.
   - `event_types` estandariza códigos, categorías y severidades en una tabla de solo lectura (`SELECT`).

---

## 3. Decisiones Técnicas y de Seguridad Acordadas

1. **MFA con PIN dinámico por correo y contador de intentos fallidos solo en memoria:**
   - El código PIN/OTP de un solo uso se genera dinámicamente en `SecureVault-Server`, se envía al `email` del usuario (`EmailService`) y se captura en JavaFX mediante el teclado virtual.
   - **No se persisten ni el PIN temporal ni el contador `failed_attempts` en base de datos** (se eliminaron `pin_hash`, `pin_salt` y `failed_attempts` de `user_credentials`). Su ciclo de vida corto vive únicamente en memoria; ante una caída o reinicio del servidor, los contadores y códigos en vuelo se limpian y el usuario solicita el reenvío de un nuevo código. (`locked_until` permanece opcionalmente en `user_credentials` para persistir bloqueos temporales si ya se alcanzó el umbral).
2. **Almacenamiento de adjuntos cifrados en `LONGBLOB`:**
   - Los 1 a 3 archivos cifrados con `AES-256-GCM` se guardan en `order_files.encrypted_content` (`LONGBLOB`, acotado con `CHECK` a máximo 10 MB por archivo) para garantizar atomicidad transaccional (ACID), portabilidad al desplegar en otra máquina y eliminación de riesgos de *Path Traversal*.
3. **Cifrado en reposo (`AES-256-GCM`):**
   - `encrypted_amount`, `encrypted_beneficiary`, `encrypted_description`, `encrypted_comment`, `encrypted_filename` y `encrypted_content` almacenan `[IV aleatorio de 12 bytes || ciphertext || tag GCM de 16 bytes]`, evitando reutilizar `(clave, IV)`.
4. **Inmutabilidad y *Hash-Chaining* (`security_audit_log`):**
   - `sv_core_app` tiene exclusivamente `SELECT, INSERT` (sin `UPDATE` ni `DELETE`).
   - El hash SHA-256 se calcula **antes** del `INSERT` usando la fórmula determinista:
     `SHA256(event_id | timestamp_ms | COALESCE(user_id,'NULL') | event_type_id | result | source_ip | details | COALESCE(order_id,'NULL') | previous_hash)`
   - `previous_hash` tiene índice `UNIQUE`, impidiendo bifurcaciones concurrentes en la cadena.
5. **Menor privilegio en MySQL (`sv_core_app`@`localhost`):**
   - `SELECT` únicamente: `roles`, `users`, `order_statuses`, `file_types`, `event_types`.
   - `SELECT, UPDATE`: `user_credentials`.
   - `SELECT, INSERT, UPDATE`: `orders`, `revoked_tokens`.
   - `SELECT, INSERT`: `order_decisions`, `order_files`, `security_audit_log`.
   - **Cero `DELETE`, `DROP`, `ALTER` o `TRIGGER`** para el usuario de aplicación.
   - Conexión SSL opcional en local por defecto (en `02_least_privilege_user.sql` queda documentado `REQUIRE SSL` para endurecimiento opcional tras validar el handshake TLS con JDK 8u202).
6. **Datos semilla temporales (3 usuarios base):**
   - Se limitan inicialmente a 3 usuarios (`operator1`, `authorizer1`, `auditor1`) con marcadores temporales en `user_credentials` hasta implementar las utilidades criptográficas en Java (`PBKDF2WithHmacSHA256` y generación de KeyStores `.p12` RSA-2048).

---

## 4. Evolución del Modelo Entidad-Relación (Inglés)

### A) Versión Inicial (6 Tablas — Línea Base Sin Normalización Extendida)

```mermaid
erDiagram
    ROLES ||--o{ USERS : "assigns"
    USERS ||--o{ ORDERS : "requests (requester_id)"
    USERS ||--o{ ORDERS : "decides (authorizer_id)"
    ORDERS ||--o{ ORDER_FILES : "attaches (1..3)"
    USERS ||--o{ REVOKED_TOKENS : "revokes"
    USERS ||--o{ SECURITY_AUDIT_LOG : "triggers"

    ROLES {
        tinyint role_id PK
        varchar name UK
        varchar description
    }

    USERS {
        int user_id PK
        varchar username UK
        varchar full_name
        varchar email UK
        tinyint role_id FK
        varchar password_hash
        varchar password_salt
        varchar pin_hash
        varchar pin_salt
        text rsa_public_key
        tinyint failed_attempts
        datetime locked_until
        boolean is_active
    }

    ORDERS {
        bigint order_id PK
        varchar folio UK
        int requester_id FK
        varbinary encrypted_amount
        varbinary encrypted_beneficiary
        varbinary encrypted_description
        varchar request_nonce UK
        bigint request_timestamp_ms
        char canonical_order_hash
        text requester_signature
        enum status
        int authorizer_id FK
        varbinary encrypted_decision_comment
        varchar decision_nonce UK
        bigint decision_timestamp_ms
        text authorizer_signature
    }

    ORDER_FILES {
        bigint file_id PK
        bigint order_id FK
        tinyint file_index
        varbinary encrypted_filename
        varchar mime_type
        int size_bytes
        char sha256_hash
        longblob encrypted_content
    }

    REVOKED_TOKENS {
        varchar jti PK
        int user_id FK
        char token_hash
        varchar reason
        datetime expires_at
        timestamp revoked_at
    }

    SECURITY_AUDIT_LOG {
        bigint event_id PK
        bigint sequence UK
        bigint timestamp_ms
        int user_id FK
        varchar actor_username
        varchar actor_role
        varchar event_type
        enum result
        varchar source_ip
        text details
        bigint order_ref_id
        char previous_hash UK
        char current_hash
    }
```

### B) Versión Final Normalizada (11 Tablas — 3FN / BCNF y Aislamiento por Seguridad)

```mermaid
erDiagram
    ROLES ||--o{ USERS : "assigns"
    USERS ||--|| USER_CREDENTIALS : "secures"
    ORDER_STATUSES ||--o{ ORDERS : "classifies"
    USERS ||--o{ ORDERS : "requests"
    ORDERS ||--o| ORDER_DECISIONS : "receives"
    USERS ||--o{ ORDER_DECISIONS : "authorizes"
    ORDERS ||--o{ ORDER_FILES : "attaches (1..3)"
    FILE_TYPES ||--o{ ORDER_FILES : "types"
    USERS ||--o{ REVOKED_TOKENS : "revokes"
    USERS ||--o{ SECURITY_AUDIT_LOG : "triggers"
    EVENT_TYPES ||--o{ SECURITY_AUDIT_LOG : "categorizes"
    ORDERS ||--o{ SECURITY_AUDIT_LOG : "references"

    ROLES {
        tinyint role_id PK
        varchar name UK
        varchar description
        timestamp created_at
    }

    USERS {
        int user_id PK
        varchar username UK
        varchar first_name
        varchar last_name
        varchar email UK
        tinyint role_id FK
        boolean is_active
        timestamp created_at
    }

    USER_CREDENTIALS {
        int user_id PK,FK
        varchar password_hash
        varchar password_salt
        text rsa_public_key
        datetime locked_until
        datetime last_login_at
        timestamp updated_at
    }

    ORDER_STATUSES {
        tinyint status_id PK
        varchar code UK
        varchar description
    }

    ORDERS {
        bigint order_id PK
        varchar folio UK
        int requester_id FK
        tinyint status_id FK
        varbinary encrypted_amount
        varbinary encrypted_beneficiary
        varbinary encrypted_description
        varchar request_nonce UK
        bigint request_timestamp_ms
        char canonical_order_hash
        text requester_signature
        timestamp created_at
    }

    ORDER_DECISIONS {
        bigint order_id PK,FK
        int authorizer_id FK
        varbinary encrypted_comment
        varchar decision_nonce UK
        bigint decision_timestamp_ms
        text authorizer_signature
        timestamp decided_at
    }

    FILE_TYPES {
        tinyint file_type_id PK
        varchar mime_type UK
        varchar extension UK
        varchar magic_bytes_hex
    }

    ORDER_FILES {
        bigint file_id PK
        bigint order_id FK
        tinyint file_index
        tinyint file_type_id FK
        varbinary encrypted_filename
        int size_bytes
        char sha256_hash
        longblob encrypted_content
        timestamp created_at
    }

    REVOKED_TOKENS {
        varchar jti PK
        int user_id FK
        varchar reason
        datetime expires_at
        timestamp revoked_at
    }

    EVENT_TYPES {
        smallint event_type_id PK
        varchar code UK
        enum category
        enum severity
        varchar description
    }

    SECURITY_AUDIT_LOG {
        bigint event_id PK
        bigint timestamp_ms
        int user_id FK
        smallint event_type_id FK
        enum result
        varchar source_ip
        text details
        bigint order_id FK
        char previous_hash UK
        char current_hash
    }
```
