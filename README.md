# SecureVault — Sistema de Gestión y Autorización de Órdenes Financieras Críticas

Proyecto final para la EE **Aspectos de Seguridad para el Desarrollo de Software** (Ingeniería de Software, AGO 26 – ENE 27).

* **Docente:** Mtro. Ramón Gómez Romero
* **Integrantes:** Oscar y Endric

---

## Descripción y Arquitectura

**SecureVault** es una aplicación distribuida enfocada en seguridad profunda (*Zero Trust* / *Security by Design*) para la emisión, firma digital (`SHA256withRSA`), autorización con no repudio y auditoría criptográfica (`SHA-256` hash-chained) de órdenes financieras críticas.

El sistema se divide en **4 capas aisladas** y un módulo de biblioteca compartida:

```text
[SecureVault-Client (JavaFX FXML, JDK 8)]
        │  TCP + TLS 1.2 (ECDHE + AES-GCM, SAN HTTPS)
        │  + Cifrado Híbrido (RSA-2048 OAEP-SHA256 + AES-256-GCM) + Token
        ▼
[SecureVault-Proxy (Proxy / WAF Java)]
        │  Rate Limiting por IP + Límite de trama anti-DoS
        │  TCP + Envoltorio M2M (Access Key ID + HmacSHA256)
        ▼
[SecureVault-Server (Core Java + JDBC)]
        │  PreparedStatement + Menor Privilegio + TLS 1.2 JDBC + Cifrado en Reposo
        ▼
[MySQL 8.0+ / 9.5+ (securevault_db — 11 tablas normalizadas)]
```

### Estructura del Repositorio

```text
SecureVault/
├── SecureVault-Common/   # Utilidades compartidas (criptografía, Framing, MiniJson, DTOs, ReadOnce*)
├── SecureVault-Client/   # Interfaz JavaFX 100% FXML (Login, Teclado Virtual, Operador, Autorizador, Auditor)
│                         # + ClienteMaliciosoApp (arnés aislado de pentesting; EXCLUIR en producción)
├── SecureVault-Proxy/    # Proxy / WAF (TLS 1.2 fail-closed, Rate Limiting, firma M2M HMAC)
├── SecureVault-Server/   # Core central (Auth, MFA, RBAC, Órdenes, Auditoría SHA-256, LocalCredentialTool)
├── sql/                  # Esquema (01), menor privilegio (02), semilla (03), verificación (04) y README
├── docs/                 # Contrato TCP congelado y protocolo/evidencias de pentesting
├── .gitignore            # Excluye binarios, llaves (.p12/.jks/.pem/.key) y sql/local_*.sql
└── README.md
```

> **Advertencia de despliegue productivo:** `securevault.client.ClienteMaliciosoApp` (junto con `ClienteMaliciosoController` y `ClienteMalicioso.fxml`) vive dentro de `SecureVault-Client` siguiendo el patrón del curso (`EjemploJWTFX`) sin estar enlazado desde `SecureVaultClient`. **Debe excluirse de cualquier empaquetado de producción.**

---

## Requisitos Previos

* **Java:** **JDK 8** obligatorio (ej. `jdk1.8.0_202`), ya que incluye JavaFX y `keytool.exe` compatibles con el proyecto. *No compilar con JDK 11+.*
* **IDE:** Apache NetBeans (proyectos *Java with Ant*) configurado con plataforma JDK 8.
* **Base de Datos:** MySQL Server 8.0+ / 9.5+ y el driver `mysql-connector-j-9.5.0.jar` ubicado en `SecureVault-Server/lib/`.

---

## Configuración Inicial

### 1. Base de Datos (MySQL)

Ejecutar los scripts en **estricto orden secuencial** desde un usuario administrador (`root`):

1. `sql/01_schema.sql` — Crea `securevault_db`, las 11 tablas normalizadas, restricciones `CHECK`, FKs y el trigger `trg_order_decision_segregation`.
2. `sql/02_least_privilege_user.sql` — Crea `'sv_core_app'@'localhost'` con menor privilegio (reemplazar localmente `'REPLACE_WITH_LOCAL_STRONG_PASSWORD'` sin subir contraseñas a GitHub; incluye opción comentada `REQUIRE SSL`).
3. `sql/03_seed_data.sql` — Inserta catálogos, los 3 usuarios base con marcadores temporales y el registro génesis `event_id = 1`.
4. `sql/local_seed_credentials.sql` *(archivo **local**, ignorado por `.gitignore`)* — Sentencias `UPDATE` generadas por `LocalCredentialTool` con hashes `PBKDF2WithHmacSHA256` y llaves públicas RSA-2048 reales.
5. `sql/04_verify_security.sql` — Verifica tablas, restricciones, privilegios y hash génesis.

Consulta [sql/README.md](sql/README.md) para la justificación del modelo de 11 tablas y las pruebas negativas `ERROR 1142`.

### 2. Generación Local de Secretos, Llaves y Almacenes TLS (`.p12`)

Ninguna llave privada, certificado ni contraseña real se versiona en Git. Usa `securevault.server.config.LocalCredentialTool` (las contraseñas se leen por consola/`stdin`, **nunca** por argumentos de línea de comandos):

```text
gen-secrets                           # Imprime SECUREVAULT_PSK, SECUREVAULT_TOKEN_SECRET y SECUREVAULT_DATA_KEY_B64
gen-core-keys <outputDir>             # Genera core_public.pem y core_private.pem (RSA-2048)
gen-user-p12 <username> <outputDir>   # Genera <username>.p12 cifrado (PKCS#12, RSA-2048) e imprime SQL UPDATE
gen-user-keys <username> <outputDir>  # Alternativa PKCS#8 DER (solo pruebas locales)
gen-tls-keystores <outputDir> <host>  # Genera proxy_tls.p12 y client_truststore.p12 con SAN IP/DNS
hash-password <username>              # Lee contraseña por consola/stdin e imprime SQL UPDATE PBKDF2
```

### 3. Variables de Entorno

| Variable | Módulo | Obligatoria | Default / Notas |
| :--- | :--- | :--- | :--- |
| `SV_DB_URL` | Server | Sí | ej. `jdbc:mysql://localhost:3306/securevault_db?useSSL=true&allowPublicKeyRetrieval=true&serverTimezone=UTC` |
| `SV_DB_USER` | Server | Sí | `sv_core_app` |
| `SV_DB_PASS` | Server | Sí | Contraseña local de `sv_core_app` |
| `SECUREVAULT_CORE_BIND_HOST` | Server | No | `127.0.0.1` |
| `SECUREVAULT_CORE_PORT` | Server / Proxy | No | `9090` |
| `SECUREVAULT_CORE_HOST` | Proxy | No | `127.0.0.1` |
| `SECUREVAULT_ACCESS_KEY_ID` | Server / Proxy | Sí | Identificador M2M del Proxy (ej. `proxy-node-01`) |
| `SECUREVAULT_PSK` | Server / Proxy | Sí | Secreto `HmacSHA256` (mínimo 32 bytes) |
| `SECUREVAULT_TOKEN_SECRET` | Server | Sí | Secreto de firma de tokens (mínimo 32 bytes) |
| `SECUREVAULT_TOKEN_TTL_SEC` | Server | No | `900` (rango `60..86400`) |
| `SECUREVAULT_CORE_PRIVATE_KEY_PATH` | Server | Sí* | Ruta a `core_private.pem` (*o usar `SECUREVAULT_CORE_PRIVATE_KEY_B64`) |
| `SECUREVAULT_DATA_KEY_B64` | Server | Opcional** | Clave AES-256 Base64 (**requerida para habilitar endpoints de órdenes**) |
| `SECUREVAULT_PROXY_BIND_HOST` | Proxy | No | `127.0.0.1` |
| `SECUREVAULT_PROXY_PORT` | Proxy / Client | No | `8443` |
| `SECUREVAULT_PROXY_HOST` | Client | No | `127.0.0.1` |
| `SECUREVAULT_TLS_ENABLED` | Proxy / Client | No | **`true` (*fail-closed*)**; solo `false` explícito desactiva TLS en pruebas locales |
| `SECUREVAULT_TLS_KEYSTORE_PATH` | Proxy | Sí (si TLS) | Ruta local a `proxy_tls.p12` |
| `SECUREVAULT_TLS_KEYSTORE_PASS` | Proxy | Sí (si TLS) | Contraseña local de `proxy_tls.p12` |
| `SECUREVAULT_TLS_TRUSTSTORE_PATH` | Client | Sí (si TLS) | Ruta local a `client_truststore.p12` |
| `SECUREVAULT_TLS_TRUSTSTORE_PASS` | Client | Sí (si TLS) | Contraseña local de `client_truststore.p12` |
| `SECUREVAULT_CORE_PUBLIC_KEY_PATH` | Client | Sí* | Ruta a `core_public.pem` (*o usar `SECUREVAULT_CORE_PUBLIC_KEY_B64`) |
| `SECUREVAULT_RATE_LIMIT_MAX_REQ` | Proxy | No | `20` (rango `1..10000`) |
| `SECUREVAULT_RATE_LIMIT_WINDOW_MS` | Proxy | No | `10000` ms (rango `1000..3600000`) |
| `SECUREVAULT_CLIENT_SO_TIMEOUT_MS` | Client | No | `15000` ms (rango `1000..60000`) |

---

## Orden de Arranque

1. **MySQL Server** (servicio activo con `securevault_db` inicializada).
2. **`SecureVault-Server`** (`securevault.server.SecureVaultServer` — escucha en `127.0.0.1:9090`).
3. **`SecureVault-Proxy`** (`securevault.proxy.SecureVaultProxy` — escucha en `127.0.0.1:8443` con TLS 1.2).
4. **`SecureVault-Client`** (`securevault.client.SecureVaultClient` — aplicación de escritorio JavaFX).

---

## Roles de Prueba (sin contraseñas en el repositorio)

| Rol | Usuario semilla | Capacidades principales |
| :--- | :--- | :--- |
| **Operador / Solicitante** | `operator1` | Crea órdenes, adjunta 1..3 archivos (PDF/PNG/JPG validados por Magic Bytes) y firma con `SHA256withRSA`. |
| **Autorizador / Supervisor** | `authorizer1` | Revisa pendientes, verifica la firma del solicitante, solicita OTP *Step-Up MFA* (teclado virtual) y aprueba/rechaza con no repudio. |
| **Oficial de Seguridad / Auditor** | `auditor1` | Consulta `security_audit_log` y ejecuta la verificación automática de integridad `SHA-256` (*Anti-Tampering*). |

---

## Documentación Relacionada

* [Contrato de Protocolo y Tramas TCP](docs/TCP_PROTOCOL_CONTRACT.md)
* [Base de Datos y Justificación de Seguridad](sql/README.md)
* [Protocolo de Pentesting Controlado y Evidencias](docs/PENTESTING_PROTOCOLO_Y_EVIDENCIAS.md)
