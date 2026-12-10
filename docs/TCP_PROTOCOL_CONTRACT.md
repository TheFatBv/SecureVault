# Contrato de Protocolo y Tramas TCP — SecureVault

**Versión del protocolo:** `1.0`  
**Estado:** Congelado (Día 1)  
**Stack:** Java JDK 8 (`SSLSocket` / `Socket` TCP/IP, UTF-8 JSON, `AES-256-GCM`, `RSA-2048`, `HmacSHA256`)

---

## 1. Arquitectura de Transporte y Seguridad por Tramo

| Tramo | Transporte | Cifrado / Autenticación | Rol de Red |
| :--- | :--- | :--- | :--- |
| **Cliente ↔ Proxy** | `SSLSocket` / `SSLServerSocket` (**TLS 1.2**) | **Cifrado Híbrido** (`RSA-2048` + `AES-256-GCM` con IV aleatorio) + **Token** `[Header].[Payload].[Signature]` | El Cliente nunca conoce la IP/puerto del Core ni de MySQL. |
| **Proxy ↔ Core** | Socket TCP (aislado en red interna) | **Envoltorio Opaco M2M** con `Access Key ID` + `HmacSHA256` (`PSK` desde variables de entorno) | El Proxy no posee la llave privada RSA del Core; solo aplica *Rate Limiting*, valida tamaño de trama y firma el reenvío. |

---

## 2. Delimitación de Tramas (*Framing* Binario Anti-DoS)

Todas las comunicaciones en ambos tramos usan **prefijo de longitud de 4 bytes**:

```text
+-------------------------------+----------------------------------------+
|  Length (4 bytes, int32 BE)   |  Payload JSON (Length bytes, UTF-8)    |
+-------------------------------+----------------------------------------+
```

### Reglas Obligatorias de Lectura (Proxy y Core)
1. **Timeout de lectura:** `socket.setSoTimeout(15000)` (15 segundos) para mitigar ataques *Slowloris*.
2. **Validación previa a memoria:** Leer primero el entero `length` (`DataInputStream.readInt()`).
3. **Límite estricto (`MAX_FRAME_BYTES`):**
   - Si `length <= 0` o `length > MAX_FRAME_BYTES`, cerrar el socket **inmediatamente sin reservar `new byte[length]`**.
   - **Límite estándar:** `16 * 1024 * 1024` bytes (**16 MiB**) para soportar órdenes con hasta 3 archivos adjuntos cifrados; para la trama M2M del Proxy se permite el sobre correspondiente (ej. `24 MiB` en Base64).

---

## 3. Trama Cliente → Core (Sobre Híbrido Cifrado)

El Cliente construye el **Payload Interno (JSON)**, genera una clave efímera **AES-256** (32 bytes) y un **IV aleatorio** (12 bytes), cifra el payload con `AES/GCM/NoPadding` (tag de 128 bits) y cifra la clave AES con la llave pública RSA-2048 del Core (`RSA/ECB/OAEPWithSHA-256AndMGF1Padding`).

### 3.1 Sobre Externo (vía TLS hacia el Proxy y opaco hasta el Core)
```json
{
  "protocolVersion": "1.0",
  "encryptedAesKey": "<Base64: clave AES-256 cifrada con RSA pública del Core>",
  "iv": "<Base64: 12 bytes aleatorios>",
  "ciphertext": "<Base64: Payload Interno cifrado con AES-256-GCM + Tag 128-bit>"
}
```

### 3.2 Payload Interno (descifrado únicamente en el Core)
```json
{
  "action": "ORDER_CREATE",
  "token": "<Header.Payload.Signature | null en AUTH_LOGIN>",
  "timestampMs": 1765392000000,
  "nonce": "<UUID v4 o 16 bytes hex aleatorios>",
  "data": { }
}
```

- **Regla Anti-Replay:** El Core rechaza cualquier petición cuyo `timestampMs` difiera más de `±60,000 ms` del reloj del servidor o cuyo `nonce` ya haya sido usado dentro de la ventana.
- **Regla de Token:** Obligatorio en todas las acciones excepto `AUTH_LOGIN` y `AUTH_VERIFY_MFA` (cuando aplique token temporal de pre-sesión).

---

## 4. Trama Proxy ↔ Core (Envoltorio Opaco M2M)

El Proxy **no descifra** el sobre del cliente. Tras validar *Rate Limiting* por IP y `MAX_FRAME_BYTES`, codifica los bytes crudos del sobre del cliente en Base64 y los envía al Core dentro de un envoltorio autenticado con `HmacSHA256`.

### Variables de Entorno Requeridas en Proxy y Core
- `SECUREVAULT_ACCESS_KEY_ID`
- `SECUREVAULT_PSK`

### 4.1 Petición Proxy → Core
```json
{
  "accessKeyId": "proxy-node-01",
  "proxyTimestampMs": 1765392000120,
  "proxyNonce": "<UUID v4>",
  "clientIp": "127.0.0.1",
  "clientFrameBase64": "<Base64 del JSON del Sobre Externo del Cliente>",
  "hmac": "<Base64 de HmacSHA256(PSK, canonicalString)>"
}
```

**Cadena canónica para `HmacSHA256` (separada por `|`):**
```text
accessKeyId + "|" + proxyTimestampMs + "|" + proxyNonce + "|" + clientIp + "|" + clientFrameBase64
```

- El Core valida `accessKeyId`, la ventana de `proxyTimestampMs` (`±30,000 ms`), unicidad de `proxyNonce` y compara `hmac` en **tiempo constante** (`MessageDigest.isEqual`). Si falla, cierra el socket sin procesar `clientFrameBase64`.

---

## 5. Trama de Respuesta (Core → Proxy → Cliente)

### 5.1 Respuesta Cifrada para el Cliente
El Core cifra el JSON de respuesta usando la **misma clave AES-256 efímera** de la petición del cliente con un **nuevo IV aleatorio de 12 bytes**:

```json
{
  "protocolVersion": "1.0",
  "iv": "<Base64: nuevo IV de 12 bytes>",
  "ciphertext": "<Base64: JSON de respuesta cifrado con AES-256-GCM + Tag 128-bit>"
}
```
*(Si el error ocurre antes de descifrar la clave AES —ej. paquete corrupto o error M2M en Proxy—, se devuelve un error genérico sin detalles internos).*

### 5.2 Payload de Respuesta (descifrado por el Cliente)
```json
{
  "status": "OK",
  "code": "200_OK",
  "message": "Operación completada correctamente",
  "timestampMs": 1765392000350,
  "data": { }
}
```

### 5.3 Respuesta M2M Core → Proxy
```json
{
  "proxyTimestampMs": 1765392000355,
  "proxyNonce": "<UUID v4>",
  "responseFrameBase64": "<Base64 del JSON de Respuesta Cifrada para el Cliente>",
  "hmac": "<Base64 de HmacSHA256(PSK, proxyTimestampMs + '|' + proxyNonce + '|' + responseFrameBase64)>"
}
```

---

## 6. Catálogo de Acciones (`action`) y Datos (`data`)

| Acción | Rol Permitido | Campos clave en `data` (Petición) |
| :--- | :--- | :--- |
| `AUTH_LOGIN` | Público | `username`, `passwordChars` (enviado cifrado, leído en `char[]` y limpiado con `Arrays.fill`) |
| `AUTH_VERIFY_MFA` | Pre-sesión | `mfaChallengeId`, `otpCode` |
| `AUTH_LOGOUT` | Autenticado | `{}` (revoca el token actual en `tokens_revocados`) |
| `ORDER_CREATE` | `OPERATOR` | `folio`, `amount`, `beneficiary`, `description`, `files` (1..3 objetos `{filename, mimeType, contentBase64, sha256}`), `canonicalOrderHash`, `requesterSignature` (`SHA256withRSA`) |
| `ORDER_LIST_PENDING` | `AUTHORIZER` | `page`, `pageSize` |
| `ORDER_GET_DETAIL` | `OPERATOR`, `AUTHORIZER` | `orderId` |
| `ORDER_DECIDE` | `AUTHORIZER` | `orderId`, `decision` (`APPROVED` \| `REJECTED`), `comment`, `otpCode` (*Step-Up MFA*), `authorizerSignature` (`SHA256withRSA`) |
| `AUDIT_GET_LOGS` | `AUDITOR` | `limit`, `offset` |
| `AUDIT_VERIFY_CHAIN` | `AUDITOR` | `{}` (recorre `bitacora_seguridad` y reporta si la cadena SHA-256 está íntegra o el primer registro alterado) |

---

## 7. Códigos de Error Estándar (`code`)

| Código | Significado |
| :--- | :--- |
| `200_OK` | Petición procesada con éxito. |
| `400_BAD_REQUEST` | JSON malformado o violación de *Domain Primitives* (monto inválido, magic bytes incorrectos, >3 archivos). |
| `401_UNAUTHORIZED` | Credenciales incorrectas, OTP inválido, token expirado, firma de token inválida o token revocado. |
| `403_FORBIDDEN` | Rol no autorizado para la acción (RBAC). |
| `403_SOD_VIOLATION` | Violación de Segregación de Funciones (`authorizer_id == requester_id`). |
| `403_INVALID_SIGNATURE` | Firma `SHA256withRSA` de orden o dictamen inválida (fallo de integridad / no repudio). |
| `409_REPLAY_DETECTED` | `nonce` duplicado o `timestampMs` fuera de ventana. |
| `429_RATE_LIMIT` | Límite de peticiones por IP/socket excedido en el Proxy. |
| `500_INTERNAL_ERROR` | Error interno genérico (sin exponer stack traces ni detalles de SQL). |
