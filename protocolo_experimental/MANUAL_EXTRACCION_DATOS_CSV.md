# Manual Detallado de Extracción de Datos Reales para los CSV (`EXP-1` a `EXP-7`)

Este manual indica **exactamente dónde nace cada valor en el sistema real**, **qué comando o script ejecutar** y **cómo registrar cada columna** en `protocolo_experimental/datasets/` sin simular datos.

---

## 0. Preparación Previa del Laboratorio (Una sola vez)

### 0.1 Rutas y herramientas reales en la estación Windows
- Repositorios en las ramas activas (nunca usar `main`):
  - Backend: `c:\Users\ASUS\dev\Chaska` (`feat/q1-security-hardening-pades-ltv-audit-arco`)
  - Agente local: `c:\Users\ASUS\dev\Killa` (`feat/q1-signing-intent-ed25519`, tag `v1.0.2`)
  - Frontend: `c:\Users\ASUS\dev\chaska-webapp` (`feat/q1-forgery-viewer-traceability-arco-onboarding`)
- Python 3.14 (`python`): los scripts `00` a `06` usan **únicamente biblioteca estándar** (no requieren `pip install`). El script `07_analyze_and_plot_figs6_8.py` usa `pandas`, `numpy`, `scipy` y `matplotlib` (ya instalados).
- Localizar `jcmd.exe` (para vuelcos de memoria en `EXP-1C`, ya que no suele estar en `PATH`):
  ```powershell
  Get-ChildItem "C:\Program Files\Java","C:\Program Files\Eclipse Adoptium","C:\Program Files\Microsoft" -Recurse -Filter "jcmd.exe" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
  ```

### 0.2 Inicializar `datasets/environment_manifest.json`
Ejecutar desde `protocolo_experimental\`:
```powershell
python .\scripts\00_collect_environment_manifest.py
```
Luego completar manualmente en [`datasets/environment_manifest.json`](datasets/environment_manifest.json) los 4 datos que dependen de hardware físico o VPS remoto:
- `client_station.pcsc_reader_model`: nombre de la lectora USB visible en *Administrador de dispositivos → Lectores de tarjetas inteligentes*.
- `client_station.pkcs11_middleware`: versión de *IDEMIA IDPlugClassic* o *Bit4id*.
- `client_station.browser_and_version`: versión de Chrome/Edge (p. ej. `Chrome 131`).
- `server_vps.*`: salida de `uname -a`, `nproc`, `free -h`, `mysql --version`, `minio --version` y `cloudflared --version` en tu VPS.

### 0.3 Arrancar `Chaska` y `KILLAgent` con configuración de laboratorio (*Hardening* Q1)
1. **Par clave Ed25519 (`signingIntent`):** si no usas clave fija en `.env`, al iniciar `Chaska` revisa en consola o inyecta un par PKCS#8 / SPKI fijo en `SECURITY_SIGNING_INTENT_PRIVATE_KEY_BASE64` (`Chaska`) y `BACKEND_INTENT_PUBLIC_KEY` (`Killa`).
2. **Backend en perfil `prod` con límite temporal 60 MB para `EXP-6`:**
   ```powershell
   cd "c:\Users\ASUS\dev\Chaska"
   $env:SPRING_PROFILES_ACTIVE = "prod"
   $env:SPRING_SERVLET_MULTIPART_MAX_FILE_SIZE = "60MB"
   $env:SPRING_SERVLET_MULTIPART_MAX_REQUEST_SIZE = "65MB"
   .\mvnw.cmd spring-boot:run
   ```
3. **Agente `KILLAgent v1.0.2`:** configurar `.env` con `KILLAGENT_SECURE_WSS=true`, `ALLOWED_ORIGINS=https://chaska.lat` (o `https://chaska.lat,http://localhost:5173` en pruebas locales) y `REQUIRE_SIGNED_INTENT=true`.

### 0.4 Cómo obtener un Bearer JWT real para los scripts REST (`EXP-2` a `EXP-6`)
1. Inicia sesión normalmente en `chaska-webapp` con tu DNIe~3.0 real.
2. Abre **DevTools (`F12`) → Console** o **Network**:
   - En **Network**, haz clic en cualquier petición a `/api/v1/...`, ve a **Request Headers → Authorization**, copia el token que sigue a `Bearer `.
   - Guárdalo en una variable de sesión PowerShell:
     ```powershell
     $env:CHASCA_JWT = "eyJhbGciOi..."
     ```

---

## 1. `exp1_killagent_adversarial.csv` (`EXP-1`: Matriz Adversarial `KILLAgent` + Ablación)

| Columna CSV | Origen exacto del valor | Cómo extraerlo |
| :--- | :--- | :--- |
| `variant_id` | Identificador único del caso (`ORIG-01`, `ALOC-01`, `PIN-01`) | Generado por `01_run_exp1_killagent.py` (o asignado en pruebas PIN). |
| `threat_class` | Taxonomía (`ORIGIN_CSWSH`, `ALOC_SIGNING_INTENT`, `PIN_HEAP_LEAK`, `PIN_SCREEN_CAPTURE`) | Etiqueta de clase del vector. |
| `ablation_mode` | `FULL` (`REQUIRE_SIGNED_INTENT=true`) o `NO_INTENT` (`REQUIRE_SIGNED_INTENT=false`) | Bandera `--ablation-mode` del script según `.env` de `KILLAgent`. |
| `origin_header` | Valor literal enviado en la cabecera HTTP `Origin` durante el *handshake* WSS | Registrado automáticamente por `01_run_exp1_killagent.py`. |
| `operation_type` | `HANDSHAKE`, `SIGN_DOCUMENT_DIGEST`, `SIGN_AUTH_CHALLENGE` o `PIN_UI` | Registrado por el script según la trama JSON enviada. |
| `intent_tamper_kind` | Tipo de manipulación (`NONE`, `MISSING_INTENT`, `CORRUPT_SIG_BIT`, `HASH_SWAP`, `ROLE_SWAP`, `DNI_SWAP`, `EXPIRED_TTL`, `REPLAY_INTENT_ID`, `RAW_JSON_SIG_MISMATCH`) | Registrado por el script al construir el sobre adulterado. |
| `expected_error_code` | Código esperado: `WS_CLOSE_1008` en handshake `Origin` o `INVALID_SIGNING_INTENT` / `MISSING_SIGNING_INTENT` | Definido en `ErrorCode.java` y `KillAgentWebSocketServer.java` L198/L381/L506. |
| `actual_outcome` | `HTTP_403_OR_1008_REFUSED`, `WS_ERROR`, `PROMPT_OPENED_ACCEPTED` o `CONNECTION_ERROR` | Leído de la respuesta HTTP de upgrade o campo `type` del JSON recibido. |
| `actual_error_code` | Campo `errorCode` del DTO `ErrorMessage.java` (ej. `INVALID_SIGNING_INTENT`), o código HTTP de rechazo | Parseado automáticamente por `01_run_exp1_killagent.py`. |
| `pin_leak_count` | N.º de ocurrencias del PIN real en volcado de memoria `jcmd` (solo filas `PIN_HEAP_LEAK`; `NA` en red) | Ejecutar `<ruta>\jcmd.exe <PID_KILLAGENT> GC.heap_dump C:\temp\killa.hprof` justo tras ingresar/cancelar un PIN ficticio de prueba (p. ej. `482913`) y buscar ASCII/UTF-16LE con Python: `python -c "d=open(r'C:\temp\killa.hprof','rb').read(); print(d.count(b'482913')+d.count('482913'.encode('utf-16le')))"`. |
| `screen_capture_blank` | `TRUE` si la ventana `AntiKeyloggerKeypadDialog` sale negra/ausente en captura DXGI/BitBlt (`NA` en red) | Tomar captura con OBS Display Capture o `CopyFromScreen` en C#/PowerShell mientras el teclado Swing está visible (`WDA_EXCLUDEFROMCAPTURE`). |
| `blocked_correctly` | `TRUE` / `FALSE` | Calculado comparando `actual_error_code` / `actual_outcome` vs. el esperado. |
| `notes` | Mensaje textual devuelto o ruta del log | Capturado automáticamente del campo `message` de `ErrorMessage` o log `Killa`. |

**Ejecución del bloque:**
```powershell
cd "c:\Users\ASUS\Desktop\proyectos personales\paper\protocolo_experimental"
python .\scripts\01_run_exp1_killagent.py --url wss://127.0.0.1:3000 --ablation-mode FULL --allowed-origin https://chaska.lat --insecure
```
*(Para capturar un sobre real para la prueba `REPLAY_INTENT_ID` y `HASH_SWAP` válido: en DevTools → Network → respuesta JSON de `POST /api/v1/document-versions/{id}/signatures/prepare`, copia el objeto `signingIntent` a un archivo `valid_intent.json` y pásalo con `--valid-intent-json valid_intent.json`. Luego cambia `REQUIRE_SIGNED_INTENT=false` en `Killa`, reinicia el agente, ejecuta con `--ablation-mode NO_INTENT` y restaura `REQUIRE_SIGNED_INTENT=true`.)*

---

## 2. `exp2_killswitch_latency.csv` (`EXP-2`: *Kill-Switch* PC/SC en Tiempo Real)

| Columna CSV | Origen exacto del valor | Cómo extraerlo |
| :--- | :--- | :--- |
| `trial_id` | `KS-001`, `KS-002`, ... | Secuencial automático de `02_run_exp2_killswitch_listener.py`. |
| `trigger_type` | `USB_HUB` (corte programático) o `MANUAL` (extracción física) | Parámetro `--trigger-type` del script. |
| `t0_removal_ns` | Timestamp monotónico del evento físico (`time.perf_counter_ns()`) | Capturado al pulsar `ENTER` simultáneo al corte `uhubctl` / extracción o marca externa de cronómetro. |
| `t1_killagent_emit_ms` | Latencia interna PC/SC→WSS (ms) | En logs de `Killa` (`KillAgentWebSocketServer` / `CardMonitor`): diferencia en ms entre detección `SCardGetStatusChange` y envío de `CARD_REMOVED`, o `t_ws_recv - t0` cuando se sincroniza con el comando USB `uhubctl`. |
| `t2_spa_lock_ms` | Tiempo hasta bloqueo efectivo en SPA (`HardwareLockOverlay`) en ms | En `chaska-webapp`: medir con `performance.now()` entre recepción en `killAgentClient.ts` (`CARD_REMOVED`) y renderizado de `WAITING_REINSERTION` en `AuthProvider.tsx`, o usar la columna `ws_arrival_ms` del listener. |
| `grace_mode` | `REINSERTED_LT_60S` o `EXPIRED_60S` | Según el escenario ejecutado en ese ensayo. |
| `reinsertion_delay_s` | Segundos reales hasta reinsertar la tarjeta (`0`..`60`, o `>60`) | Cronometrado por `02_run_exp2_killswitch_listener.py` o manual. |
| `revoke_http_status` | Código HTTP de `DELETE /api/v1/hardware-token-sessions/{sessionId}` | Visible en DevTools → Network al vencer los 60 s (`200`/`204`), o `NA` si se reinsertó antes de 60 s. |
| `api_call_post_revoke_status` | Código HTTP al consultar `GET /api/v1/users/me` tras la revocación | Sonda automática del script `02` (esperado: `401` o `403`). |
| `cutoff_succeeded` | `TRUE` / `FALSE` | `TRUE` si `CARD_REMOVED` se recibió en $<10$ ms locales y el acceso API post-expiración quedó bloqueado (`401`/`403`). |

---

## 3. `exp3_pdf_forgery_corpus.csv` (`EXP-3`: Corpus de Falsificación PDF y Controles Negativos)

| Columna CSV | Origen exacto del valor | Cómo extraerlo |
| :--- | :--- | :--- |
| `sample_id` | Nombre/ID del PDF (`A1-01`, `A2-RAST-01`, `BEN-01`) | Tomado del archivo `.pdf` o manifiesto del corpus. |
| `vector_family` | `A1`, `A2_TEXT`, `A2_RASTER`, `A3`, `SHADOW`, `DOCMDP`, `BENIGN` | Clasificación real del PDF en tu corpus (puedes generarlo extendiendo los constructores de [PdfSignatureForensicAnalyzerUnitTest.java](file:///c:/Users/ASUS/dev/Chaska/src/test/java/org/com/platform/chaska/signatureengine/PdfSignatureForensicAnalyzerUnitTest.java)). |
| `attack_subtype` | Detalle específico (p. ej. `DNI_MISMATCH`, `STAMP_IMAGE_NO_SIG`, `DOCMDP_P1_APPEND`) | Definido en el `manifest.json` del corpus. |
| `is_malicious` | `TRUE` para adversariales, `FALSE` para los 50 controles negativos | Etiqueta *ground truth*. |
| `signed_prior_count` | Entero: cantidad de firmas criptográficas previas (`embeddedSignatures.length`) | Extraído automáticamente de `GET /api/v1/document-versions/{versionId}/viewer-summary → embeddedSignatures`. |
| `chasca_detected` | `TRUE` si `visualForgeryWarnings` es no vacío | Extraído automáticamente por `03_run_exp3_pdf_forgery.py`. |
| `chasca_warning_codes` | Códigos concatenados con `;` (`visualForgeryWarnings[*].vectorCode`) | Extraído automáticamente de `viewer-summary` JSON. |
| `chasca_severity` | Severidad máxima (`CRITICAL`, `HIGH`, `NONE`) | Extraído automáticamente de `visualForgeryWarnings[*].severity`. |
| `acrobat_alerted` | `TRUE` / `FALSE` (manual al abrir el mismo PDF en Adobe Acrobat Reader) | Completar manualmente revisando el panel de firmas de Acrobat (`Firma no válida/desconocida` vs. aceptada visualmente). |
| `browser_viewer_alerted` | `TRUE` / `FALSE` (manual al abrir el PDF en Chrome/Edge PDFium) | Completar manualmente verificando si el visor nativo muestra alerta forense (`FALSE` si solo dibuja el sello visual sin validar). |
| `execution_phase` | `INGESTION_AND_VIEWER` o `SIGNING_GATE` | Fase evaluada. |

**Ejecución del bloque:**
```powershell
python .\scripts\03_run_exp3_pdf_forgery.py --api-base https://api.chaska.lat --jwt $env:CHASCA_JWT --expedient-id <UUID_EXPEDIENTE> --corpus-manifest .\corpus\exp3_manifest.json
```

---

## 4. `exp4_pades_lt_validation.csv` (`EXP-4`: Conformidad `PAdES-BASELINE-LT`)

| Columna CSV | Origen exacto del valor | Cómo extraerlo |
| :--- | :--- | :--- |
| `doc_id` | ID o código del expediente firmado (`EXP4-001`..`EXP4-060`) | Nombre del archivo PDF exportado desde `GET /api/v1/documents/{id}/versions/{vid}/content`. |
| `doc_stratum_mb` | Tamaño real (`0.1`, `1`, `5`, `20`, `50`) | Tamaño en MB del archivo original antes de firmar. |
| `signature_count` | `1`, `2`, `3` | Número de firmas incrementales aplicadas al PDF. |
| `has_preloaded_cert` | `TRUE` si usó `GET_SIGNING_CERTIFICATE` | Por defecto `TRUE` en `chaska-webapp`. |
| `subfilter` | `ETSI.CAdES.detached` (o `adbe.pkcs7.detached`) | Campo `embeddedSignatures[i].subFilter` en `viewer-summary` o reporte EU DSS. |
| `has_rfc3161` | `TRUE` / `FALSE` | Campo `embeddedSignatures[i].hasRfc3161Timestamp`. |
| `has_dss` | `TRUE` / `FALSE` | Campo `embeddedSignatures[i].hasDssValidationData`. |
| `eu_dss_indication` | `TOTAL_PASSED`, `INDETERMINATE`, `TOTAL_FAILED` | Respuesta REST de EU DSS `SimpleReport.signatureOrTimestamp[0].Indication` (o portal web EU DSS Demo). |
| `eu_dss_sub_indication` | Sub-indicación si no es `TOTAL_PASSED` (si pasa, `NONE`) | `SimpleReport.signatureOrTimestamp[0].SubIndication`. |
| `eu_dss_profile` | Perfil detectado (`PAdES-BASELINE-LT`, `PAdES-BASELINE-T`, etc.) | `DiagnosticData` / `ValidationReport` de EU DSS. |
| `reniec_validator_status` | Veredicto de validador nacional (ReFirma / Firma ONPE): `VALIDA`, `OBSERVADA`, `INVALIDA` | Registrar resultado al verificar una submuestra o totalidad de PDFs con el validador oficial instalado. |
| `future_date_ltv_valid` | `TRUE` / `FALSE` | Resultado de EU DSS pasando `--validation-time-iso` posterior al `notAfter` del certificado firmante (verifica si `/DSS` sostiene LTV). |

---

## 5. `exp5_antidba_worm_durability.csv` (`EXP-5`: Anti-$\mathcal{A}_{\text{DBA}}$ + Durabilidad `kill -9`)

| Columna CSV | Origen exacto del valor | Cómo extraerlo |
| :--- | :--- | :--- |
| `run_id` | `EXP5-001`, ... | Generado por `05_run_exp5_antidba.py`. |
| `test_category` | `SQL_TAMPERING`, `WORM_API_DELETE` o `DURABILITY_KILL9` | Categoría de la prueba. |
| `attack_type` | `UPDATE_PAYLOAD`, `DELETE_MIDDLE_ROW`, `DROP_TRIGGER_UPDATE`, `TRUNCATE_TAIL`, `TABLE_SWAP`, `S3_DELETE_OBJECT`, `KILL9_SYNC_VS_ASYNC` | Tipo exacto ejecutado en MySQL / MinIO / JVM. |
| `anchor_interval_n` | `1`, `10`, `100`, `1000` | Valor activo de `SECURITY_AUDIT_ANCHOR_INTERVAL`. |
| `chain_length` | Filas totales en `immutable_audit_logs` antes del ataque | `SELECT COUNT(*) FROM immutable_audit_logs;` |
| `truncated_k` | Filas borradas al final (`0`, `1`, `5`, `N-1`, `N`, `2N`) | Número de filas eliminadas mediante `DELETE ... ORDER BY log_id DESC LIMIT k` (tras deshabilitar trigger en escenario $\mathcal{A}_{\text{DBA}}$). |
| `db_user_privilege` | `DBA_ROOT` (para SQL) o `MINIO_APP_USER` (para WORM) | Usuario utilizado en la prueba. |
| `detected_status` | Veredicto real de `POST /api/v1/audit-logs/verifications` | Si `isTampered == false` → `VERIFIED_INTACT`; si `true`, tomar el estado en `diagnosticDetails` (`TAIL_TRUNCATION_OR_REPLACEMENT` o `CORRUPTED_ROW`). |
| `detected_log_id` | Primer ID comprometido o ancla reportada | Campo `compromisedLogIds[0]` de `AuditIntegrityReport.java` (o `NA` si intacto). |
| `events_lost_after_kill9` | Eventos faltantes en MySQL tras `kill -9` (`0` en `recordSynchronous`) | Diferencia entre peticiones HTTP `200/201` confirmadas antes de `kill -9` y filas encontradas en `immutable_audit_logs` tras reiniciar. |
| `s3_worm_delete_blocked` | `TRUE` si MinIO devuelve `AccessDenied` / `ObjectLock` al borrar | Código de error S3 al ejecutar `mc rm` sobre el bucket `chasca-document-bucket` y `audit-anchors/`. |

---

## 6. `exp6_jvm_e2e_benchmarks.csv` (`EXP-6`: Micro-Benchmarks Multi-JVM, TOST y Concurrencia)

> **Regla crítica de aislamiento:** Nunca mezcles el tiempo del chip físico ni de red externa TSA/OCSP con el cálculo en servidor JVM; regístralos en sus columnas independientes (`t_chip_rsa_ms`, `t_ocsp_crl_ms`, `t_tsa_rfc3161_ms`).

| Columna CSV | Unidad | Cómo extraer exactamente el valor |
| :--- | :--- | :--- |
| `system_variant` | texto | `CHASCA`, `B_LOC` (MySQL local sin HMAC ni Object Lock WORM) o `B0` (flujo tradicional). |
| `benchmark_block` | texto | `E2E_TOST`, `AUDIT_VERIFY_SCALING` o `CONCURRENCY_K6`. |
| `jvm_invocation` | entero `1..10` | Número de reinicio independiente de la JVM (`1` a `10`) según Georges et al. / Kalibera & Jones. |
| `iteration_idx` | entero `1..45` | Número de corrida dentro de la JVM; marcar `is_warmup=TRUE` en las primeras `15` (descartadas en el análisis). |
| `doc_size_mb` | MB | `0.1`, `1`, `5`, `20`, `50`. |
| `audit_chain_rows` | entero | Conteo `SELECT COUNT(*) FROM immutable_audit_logs` al momento de la prueba (`1000` a `1000000`). |
| `anchor_interval_n` | entero | `1`, `10`, `100`, `1000`. |
| `concurrency_vus` | entero | Usuarios virtuales (`1`, `10`, `25`, `50`, `100`). |
| `t_prepare_ms` | ms | Duración medida de `POST /api/v1/document-versions/{vid}/signatures/prepare` (cálculo hash `/ByteRange` + DER `signedAttrs` + `signingIntent`). |
| `t_ws_roundtrip_ms` | ms | En `chaska-webapp` o cliente de prueba: tiempo total de `SIGN_DOCUMENT_DIGEST` por WSS menos `t_chip_rsa_ms` (aislando el ingreso humano de PIN). |
| `t_chip_rsa_ms` | ms | **Valor clave para TOST:** tiempo exclusivo de `C_Sign` en PKCS\#11 (registrado en logs de `KILLAgent` alrededor de `signature.sign()` / `C_Sign`, sin incluir el tiempo que el usuario tarda digitando el PIN en pantalla). |
| `t_ocsp_crl_ms` | ms | Duración de `PkiRevocationValidator.validateRevocation` (registrar caché caliente vs. fría en `notes`). |
| `t_tsa_rfc3161_ms` | ms | Duración de llamada HTTP a DigiCert/FreeTSA (`TsaRestClient.request`). |
| `t_dss_embed_ms` | ms | Duración de guardado incremental `/DSS` en `PdfBoxSignatureStampRendererAdapter.embedDssValidationInformation`. |
| `t_forensic_ms` | ms | Duración de `PdfSignatureForensicAnalyzer.analyze` en ingesta / visor / post-firma. |
| `t_minio_worm_ms` | ms | Duración de subida S3 + Object Lock `COMPLIANCE`. |
| `t_audit_hmac_ms` | ms | Duración de sellado HMAC 9 campos (+ ancla si $k \bmod N = 0$). |
| `t_verify_chain_ms` | ms | Duración de `POST /api/v1/audit-logs/verifications` (medido por `06_run_exp6_benchmarks.py`). |
| `t_total_e2e_ms` | ms | Suma computacional del flujo sin espera humana de tipeo de PIN. |
| `throughput_ops_s` | ops/s | `http_reqs` / s reportado por `k6` o `06_run_exp6_benchmarks.py` en pruebas de concurrencia. |

---

## 7. `exp7_usable_security_study.csv` (`EXP-7`: Estudio de Seguridad Usable)

*Solo recolectar tras aprobación escrita del Comité de Ética de Investigación UPC y consentimiento informado (Ley N.º 29733).*

| Columna CSV | Origen exacto y fórmula |
| :--- | :--- |
| `participant_anon_id` | Pseudónimo anónimo `P01`..`P20` (nunca almacenar DNI ni nombre real en el CSV). |
| `ong_role` | `CREATOR`, `REVIEWER`, `SIGNER`, `AUDITOR` o `ADMIN`. |
| `order_group` | `AB` (inicia con `CHASCA`, luego `BASELINE_B0`) o `BA` (orden inverso para contrabalancear aprendizaje). |
| `condition` | `CHASCA` o `BASELINE_B0` (cada participante produce **2 filas**: una por condición). |
| `forged_docs_total` / `tp_forged_detected` | De 3 PDFs falsificados mostrados en esa condición, cuántos identificó correctamente como sospechosos/alterados (`0`..`3`). |
| `benign_docs_total` / `fp_benign_flagged` | De 3 PDFs legítimos mostrados en esa condición, cuántos marcó erróneamente como falsos (`0`..`3`). |
| `mean_task_time_s` | Promedio en segundos desde que abre el documento hasta emitir su dictamen (cronometrado por observador o timestamp UI). |
| `pin_errors_count` | Cantidad de reintentos fallidos de PIN cometidos en `AntiKeyloggerKeypadDialog` durante las tareas de firma (`0` en `BASELINE_B0`). |
| `sus_score` | **Fórmula estándar Brooke (1996)** sobre los 10 ítems Likert (`1`..`5`):<br>`SUS = 2.5 * (sum(q_impares - 1) + sum(5 - q_pares))` (rango `0.0` a `100.0`). |
| `nasa_tlx_score` | **Raw NASA-TLX (Hart & Staveland 1988)** sobre las 6 subescalas de `0` a `100` (Demanda Mental, Física, Temporal, Rendimiento, Esfuerzo, Frustración): media aritmética de las 6 subescalas (`sum(d1..d6) / 6.0`). |
