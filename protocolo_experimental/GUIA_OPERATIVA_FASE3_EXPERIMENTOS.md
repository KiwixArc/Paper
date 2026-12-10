# Guía Operativa de Ejecución Experimental — Fase 3 (Estándar Q1)

Esta guía operacionaliza el protocolo de la **Sección 6** de [`main.tex`](../main.tex) sobre el sistema real implementado (**Chaska**, **KILLAgent v1.0.2**, **chaska-webapp**, **Cloudflare Workers + cloudflared**, **MySQL 8.0** y **MinIO S3 WORM**).

> **Principio de integridad científica:** Ninguna celda de resultado se rellena ni se simula por adelantado. Todos los datos deben provenir de ejecuciones instrumentadas reales guardadas en los CSV de [`templates_csv/`](templates_csv/).

---

## 1. Configuración Base de Laboratorio (*Hardening* Exacto)

Antes de iniciar cualquier bloque experimental (`EXP-1` a `EXP-7`), verificar las propiedades reales de ejecución y registrar su estado en [`templates_csv/environment_manifest.template.json`](templates_csv/environment_manifest.template.json) (guardado por corrida como `environment_manifest.json`).

### 1.1 Backend (`Chaska` — `application.properties` + `application-prod.properties`)

Activar el perfil productivo (`SPRING_PROFILES_ACTIVE=prod`) y confirmar los conmutadores de endurecimiento:

```properties
SPRING_PROFILES_ACTIVE=prod
security.pki.allow-sandbox-bypass=false
security.auth.perimeter-mtls-header.enabled=false
security.pki.revocation.fail-closed=true
security.pki.revocation.timeout-ms=3000
security.signature.strict-prepared-session=true
security.signing-intent.private-key-base64=<CLAVE_PRIVADA_ED25519_BASE64_PKCS8>
security.audit.hmac-secret=<SECRETO_HMAC_MIN_256_BITS>
security.audit.anchor-interval=100
storage.minio.default-retention-mode=COMPLIANCE
signature.tsa.enabled=true
signature.tsa.url=http://timestamp.digicert.com
signature.tsa.fallback-url=https://freetsa.org/tsr
signature.tsa.timeout-ms=5000
```

> **Advertencia operativa crítica para `EXP-6` (estrato de 50 MB):** Los límites por defecto en `application.properties` son `spring.servlet.multipart.max-file-size=25MB` y `spring.servlet.multipart.max-request-size=30MB`. Para medir el estrato de **50 MB** en `EXP-6` (equivalencia TOST en chip y regresión en servidor), levantar temporalmente esos límites en el entorno de laboratorio a:
> ```properties
> spring.servlet.multipart.max-file-size=60MB
> spring.servlet.multipart.max-request-size=65MB
> ```
> y documentarlo en `environment_manifest.json` sin alterar los límites productivos de la ONG si su política de carga es 25 MB.

### 1.2 Agente Local (`KILLAgent v1.0.2` — `ConfigurationLoader.java`)

```dotenv
ENVIRONMENT=production
KILLAGENT_HOST=127.0.0.1
KILLAGENT_PORT=3000
KILLAGENT_SECURE_WSS=true
ALLOWED_ORIGINS=https://chaska.lat
BACKEND_INTENT_PUBLIC_KEY=<CLAVE_PUBLICA_ED25519_X509_SPKI_BASE64>
REQUIRE_SIGNED_INTENT=true
RENIEC_PKCS11_DLL_PATH_DNI3=C:\Program Files\IDEMIA\IDPlugClassic\DLLs\idplug-pkcs11.dll
```

*Conmutador de ablación en `EXP-1`:* Únicamente para medir la ablación del sobre Ed25519 en `EXP-1`, ejecutar una matriz controlada alternando `REQUIRE_SIGNED_INTENT=false` frente a `REQUIRE_SIGNED_INTENT=true`, restaurando `true` inmediatamente al finalizar el bloque.

---

## 2. Plan Detallado por Bloque Experimental (`EXP-1` a `EXP-8`)

### Separación estadística obligatoria
1. **Controles deterministas (`EXP-1`, `EXP-3`, `EXP-4`, `EXP-5`):** Evitar *pseudo-replicación* (no inflar $N$ repitiendo 100 veces el mismo vector determinista). La unidad experimental es **una variante adversarial o muestra documental distinta**, reportando tasa de cobertura/detección exacta (**TPR/FPR**) y contraste por **ablación**.
2. **Fenómenos físicos con falla cero (`EXP-2`):** Ante $0$ fallos en $n$ ensayos independientes, calcular la cota superior de tasa de falla mediante la **regla de tres** ($p_{\max} \approx 3/n$ con 95 \% de confianza).
3. **Invarianza en chip vs. escalado en servidor (`EXP-6`):** Aplicar prueba de equivalencia estadística **TOST** (*Two One-Sided Tests*, Lakens 2017) sobre $T_{\text{chip}}$ con margen $\Delta = \pm 5\%$ respecto al estrato de referencia (1 MB), y protocolo multi-JVM (10 JVMs $\times$ 30 corridas tras calentamiento, Georges et al. 2007 / Kalibera & Jones 2013) con ajuste **Holm--Bonferroni**.
4. **Estudio humano (`EXP-7`):** Diseño intra-sujeto contrabalanceado (AB/BA) evaluado con prueba exacta de **McNemar** (detección visual) y **Wilcoxon** para muestras pareadas (SUS y NASA-TLX).

---

### `EXP-1` — Matriz Adversarial de `KILLAgent` y Ablación (`I_1`)
- **Invariante verificada:** $I_1$ (resistencia CSWSH sobre `Origin`, anti-sustitución de intención $\mathcal{A}_{\text{loc}}$, anti-*replay* y aislamiento de PIN en memoria/pantalla).
- **Precondiciones:** `KILLAGENT_SECURE_WSS=true`, `ALLOWED_ORIGINS=https://chaska.lat`, y comparación pareada con `REQUIRE_SIGNED_INTENT=true` (completo) vs. `REQUIRE_SIGNED_INTENT=false` (ablación).
- **Tamaño y clases ($\ge 40$ variantes distintas):**
  - *Clase A ($\ge 25$ variantes `Origin` RFC 6454):* origen ausente, `"null"`, `http://chaska.lat` (downgrade HTTP), sufijo malicioso `https://chaska.lat.evil.test`, prefijo falso `https://evil-chaska.lat`, subdominio arbitrario no permitido, puerto alterado, espacio en blanco, URL con credenciales embebidas.
  - *Clase B ($\ge 8$ variantes $\mathcal{A}_{\text{loc}}$ / E6 con `Origin` falsificado a `https://chaska.lat`):* `signingIntent` ausente, firma Ed25519 corrupta en 1 bit, sustitución de `documentHash` tras firmar, sustitución de `documentTitle`/`signerRole`, sustitución de `expectedDni`, sobre expirado (`expiresAt` vencido), reutilización del mismo `intentId` (*replay*), y `signatureBase64Url` firmando JSON decodificado en lugar de `payloadBase64Url` UTF-8.
  - *Clase C ($\ge 7$ pruebas de aislamiento de PIN en estación Windows):* volcado de heap JVM tras ingreso y cierre/cancelación/timeout con `jcmd <pid> GC.heap_dump`, búsqueda de cadenas de 6 dígitos PIN ingresados (`strings`), captura de pantalla mediante API DXGI Desktop Duplication y GDI `BitBlt` mientras `AntiKeyloggerKeypadDialog` está abierto (`WDA_EXCLUDEFROMCAPTURE`).
- **Herramientas:** Script cliente Python (`websockets` + `ssl`) enviando handshake WSS crudo y tramas JSON, `jcmd`, script PowerShell/C# de captura DXGI/BitBlt.
- **CSV de salida:** [`templates_csv/exp1_killagent_adversarial.csv`](templates_csv/exp1_killagent_adversarial.csv).

---

### `EXP-2` — Vinculación Física y *Kill-Switch* PC/SC (`I_1`)
- **Invariante verificada:** $I_1$ (revocación física $\pi(u,t)=0$ en $<10$ ms locales tras `CARD_REMOVED` y bloqueo efectivo en SPA/API).
- **Precondiciones:** Sesión activa establecida con DNIe 3.0 real; reloj monotónico sincronizado en estación cliente (`System.nanoTime()` en `KILLAgent`, `performance.now()` en navegador); *heartbeat* activo cada 35 s (`ENV.HARDWARE_HEARTBEAT_INTERVAL_MS`).
- **Tamaño de muestra:** $\ge 60$ desconexiones programáticas USB mediante hub con control por puerto (`uhubctl`) + $30$ extracciones manuales físicas del DNIe en lectora PC/SC ($n \ge 90$ eventos independientes).
- **Procedimiento:**
  1. Medir $t_0 \rightarrow t_1$: cambio de estado PC/SC detectado por `SCardGetStatusChange` hasta emisión de `C_Logout`, limpieza de `char[]` PIN y envío del evento `CARD_REMOVED` por WSS.
  2. Medir $t_1 \rightarrow t_2$: recepción en `KillAgentProvider`/`AuthProvider` y activación de `HardwareLockOverlay` (`hardwareLockStatus = 'WAITING_REINSERTION'`).
  3. Registrar comportamiento en dos sub-modos: (a) reinserción antes de 60 s exigiendo reto+PIN nuevo (`verifyReinsertedDnie`), y (b) espera $> 60$ s verificando ejecución automática de `DELETE /api/v1/hardware-token-sessions/{id}` y rechazo HTTP `401`/`403` posterior en la API.
- **Análisis:** Mediana ($p50$), $p95$, $p99$ por tramo y cota regla de tres $p_{\max} \approx 3/n$ sobre fallos de corte.
- **CSV de salida:** [`templates_csv/exp2_killswitch_latency.csv`](templates_csv/exp2_killswitch_latency.csv).

---

### `EXP-3` — Corpus de Falsificación PDF y Controles Negativos (`I_3`)
- **Invariante verificada:** $I_3$ (detección en servidor de vectores A1--A3 textuales/rasterizados, violaciones `/Perms /DocMDP` y actualizaciones incrementales *Shadow*, sin falsos positivos en firmas válidas).
- **Corpus ($N \ge 95$ documentos):**
  - $\ge 15$ familias adversariales $\times 3$ variaciones cada una ($\ge 45$ PDFs maliciosos): `A1` discrepancia de DNI y Nombre común; `A2` `/Widget` texto, `/Stamp` texto, y `/Stamp`/`/Widget` puramente rasterizado (`PDImageXObject`, sin texto); `A3` documento sin firmas válidas con campo `/Sig` vacío, contenido visual en flujo de página o sello rasterizado; `Shadow` con mutación incremental de página tras firma; `Shadow` entre dos firmas secuenciales; y violaciones `/Perms /DocMDP` (`P=1`, `P=2`, `P=3`).
  - $50$ controles negativos benignos (PDFs legítimos firmados PAdES-BASELINE-LT en simple y multifirma sin anomalías).
- **Procedimiento y comparadores:** Ingestar y consultar `GET /api/v1/documents/{id}/viewer-summary` en `Chaska` registrando `visualForgeryWarnings` y `embeddedSignatures`; contrastar el mismo corpus contra dos lectores de referencia (Adobe Acrobat Reader y visor nativo Chromium/PDF.js) registrando si alertan o enmascaran al firmante real.
- **CSV de salida:** [`templates_csv/exp3_pdf_forgery_corpus.csv`](templates_csv/exp3_pdf_forgery_corpus.csv).

---

### `EXP-4` — Conformidad e Interoperabilidad `PAdES-BASELINE-LT` (`I_3`)
- **Invariante verificada:** $I_3$ (conformidad normativa ETSI EN 319 102-1 y preservación multifirma LTV).
- **Muestra:** $n = 60$ documentos firmados estratificados: 20 de firma única, 20 con 2 firmas secuenciales incrementales (Author + Approver), y 20 con $\ge 3$ firmas y estratos $\{0.1, 1, 5, 20, 50\}$ MB.
- **Precondiciones:** Ruta primaria con `GET_SIGNING_CERTIFICATE` habilitada (`ETSI.CAdES.detached` + `signedAttrs` DER + RFC 3161 TSA + diccionario `/DSS` con `Certs`, `OCSPs`, `CRLs`, `/VRI`).
- **Procedimiento:** Validar cada PDF generado en el validador independiente **EU DSS** (instancia standalone/REST oficial) y en el validador nacional **RENIEC** / **Firma ONPE/Refirma**, además de una prueba de validación retrospectiva simulando fecha posterior a la expiración del certificado firmante usando únicamente evidencias incrustadas en `/DSS`.
- **CSV de salida:** [`templates_csv/exp4_pades_lt_validation.csv`](templates_csv/exp4_pades_lt_validation.csv).

---

### `EXP-5` — Matriz Anti-$\mathcal{A}_{\text{DBA}}$, Ventana $N-1$ y Durabilidad (`I_4`)
- **Invariante verificada:** $I_4$ (detección determinista en $\mathcal{O}(n)$ y cero pérdida de eventos críticos ante falla abrupta).
- **Factor de diseño:** Intervalo de anclaje $N \in \{1, 10, 100, 1000\}$ (`security.audit.anchor-interval`).
- **Ataques SQL ($\ge 12$ familias $\times 4$ valores de $N = 48$ corridas):** `UPDATE` directo de payload/actor/hash sobre fila intermedia y primera fila; `DELETE` de fila intermedia; `DROP TRIGGER` seguido de `UPDATE` silencioso; truncamiento de las últimas $k \in \{1, 5, N-1, N, 2N\}$ filas; sustitución completa de tabla por cadena re-calculada con otra semilla sin acceso a $K_{\text{audit}}$; borrado de ancla en S3 bajo rol con permisos estándar (validando bloqueo `COMPLIANCE`).
- **Prueba de durabilidad (`kill -9`):** Disparar 20 eventos críticos vía `recordSynchronous` y 200 eventos asíncronos en `JvmAuditQueueWorker`, enviar `SIGKILL` (`kill -9`) al proceso Java inmediatamente tras responder HTTP `200/201` en firma/login, reiniciar servicio y auditar eventos persistidos en MySQL + `verifyCompleteAuditTrail`.
- **CSV de salida:** [`templates_csv/exp5_antidba_worm_durability.csv`](templates_csv/exp5_antidba_worm_durability.csv).

---

### `EXP-6` — Micro-Benchmarks Multi-JVM, Equivalencia TOST y Concurrencia (`I_1`–`I_4`)
- **Invariante y RQs:** $I_1$–$I_4$, RQ3 (costo frente a $B_{\text{loc}}$ y frontera Pareto RPO vs. IOPS) y RQ4 (equivalencia TOST en chip y linealidad en servidor).
- **Protocolo de benchmarking JVM (Georges et al. 2007; Kalibera & Jones 2013):**
  - 5 estratos de tamaño documental: $\{0.1, 1, 5, 20, 50\}$ MB (con `max-file-size=60MB` temporal).
  - 10 invocaciones independientes de JVM $\times$ 30 iteraciones medidas por estrato tras 15 iteraciones de calentamiento JIT (usando JMH para micro-operaciones de núcleo PAdES/forense/HMAC y cronómetro monotónico por tramo para flujo completo con chip físico).
  - **Aislamiento de red externa:** Medir por separado (a) flujo con caché OCSP/CRL caliente y TSA medida en columna independiente, y (b) flujo en frío, evitando atribuir variaciones de Internet al cálculo en JVM.
  - **Pruebas de auditoría:** Escalado de `verifyCompleteAuditTrail` sobre $|\mathcal{L}| \in \{10^3, 10^4, 10^5, 10^6\}$ filas y medición de IOPS/latencia variando $N \in \{1, 10, 100, 1000\}$ frente a $B_{\text{loc}}$.
  - **Concurrencia HTTP:** Pruebas con `k6` (1, 10, 25, 50, 100 usuarios virtuales) sobre lectura, evaluación PEP/PDP ABAC, *Step-Up* `428`, visor y firma simulada en servidor.
- **CSV de salida:** [`templates_csv/exp6_jvm_e2e_benchmarks.csv`](templates_csv/exp6_jvm_e2e_benchmarks.csv).

---

### `EXP-7` — Estudio de Seguridad Usable Intra-Sujeto (`I_3`)
- **Requisitos previos obligatorios:** Aprobación del Comité de Ética de Investigación UPC y firma de consentimiento informado (Ley N.º 29733 y D.S. N.º 016-2024-JUS).
- **Participantes:** $n = 12$–$20$ usuarios representativos de los roles de la ONG (creadores, revisores, firmantes, auditores).
- **Diseño:** Experimental intra-sujeto contrabalanceado (mitad inicia en condición A *Ch'asca*, mitad en condición B *lector PDF convencional / $B_0$*), evaluando 6 documentos por condición (3 legítimos + 3 falsificados A1/A2/A3-*Shadow* balanceados).
- **Métricas:** Tasa de detección correcta de falsificaciones (comparada con McNemar pareado), tasa de falsa alarma en legítimos, tiempo por tarea, tasa de error en ingreso de PIN, puntaje **SUS** (Brooke 1996, 0–100) y carga cognitiva **NASA-TLX** (Hart & Staveland 1988, 0–100), analizados con prueba de Wilcoxon y tamaño de efecto $r$.
- **CSV de salida:** [`templates_csv/exp7_usable_security_study.csv`](templates_csv/exp7_usable_security_study.csv).

---

### `EXP-8` (Opcional) — Verificación Simbólica en Tamarin / ProVerif
Si el equipo desea complementar la validación empírica con prueba formal en el modelo Dolev--Yao, modelar en `ProVerif` el protocolo combinado de 2 fases + `signingIntent` Ed25519 + `C_Sign` (`nonRepudiation`) verificando lemas de correspondencia inyectiva (*injective agreement*) entre sesión JWT, DNIe físico y paquete firmado ante adversario web/local.

---

## 3. Diccionario de Métricas y Vínculo con Gráficos (Figs. 6–8)

| Archivo CSV | Bloque | Variables / Métricas Clave | Alimenta Tabla / Figura |
| :--- | :--- | :--- | :--- |
| [`exp1_killagent_adversarial.csv`](templates_csv/exp1_killagent_adversarial.csv) | `EXP-1` | `variant_id`, `threat_class`, `ablation_mode` (`FULL`/`NO_INTENT`), `http_ws_outcome`, `expected_error_code`, `pin_leak_count`, `blocked_correctly` | Tabla `tab:res_killagent_killswitch` |
| [`exp2_killswitch_latency.csv`](templates_csv/exp2_killswitch_latency.csv) | `EXP-2` | `trigger_type` (`USB_HUB`/`MANUAL`), `t_pcsc_detect_ms`, `t_wss_emit_ms`, `t_spa_lock_ms`, `t_grace_revoke_ms`, `api_rejected_after_revoke` | Tabla `tab:res_killagent_killswitch` y **Fig. 6b** (ECDF *Kill-Switch*) |
| [`exp3_pdf_forgery_corpus.csv`](templates_csv/exp3_pdf_forgery_corpus.csv) | `EXP-3` | `vector_family` (`A1`/`A2_TEXT`/`A2_RASTER`/`A3`/`SHADOW`/`DOCMDP`/`BENIGN`), `chasca_detected`, `warning_codes`, `acrobat_alerted`, `browser_alerted` | Tabla `tab:res_pdf_pades` |
| [`exp4_pades_lt_validation.csv`](templates_csv/exp4_pades_lt_validation.csv) | `EXP-4` | `doc_stratum_mb`, `signature_count`, `subfilter`, `eu_dss_indication`, `eu_dss_profile`, `reniec_valid`, `future_date_ltv_valid` | Tabla `tab:res_pdf_pades` |
| [`exp5_antidba_worm_durability.csv`](templates_csv/exp5_antidba_worm_durability.csv) | `EXP-5` | `attack_type`, `anchor_interval_n`, `truncated_k`, `detected_status`, `detected_index`, `events_lost_after_kill9` | Tabla `tab:res_antidba_rpo` y **Fig. 7b** (Pareto RPO/IOPS) |
| [`exp6_jvm_e2e_benchmarks.csv`](templates_csv/exp6_jvm_e2e_benchmarks.csv) | `EXP-6` | `system_variant` (`CHASCA`/`B_LOC`/`B0`), `jvm_invocation`, `run_idx`, `size_mb`, `t_prepare_ms`, `t_chip_rsa_ms`, `t_tsa_rfc3161_ms`, `t_dss_embed_ms`, `t_forensic_ms`, `t_minio_worm_ms`, `t_audit_hmac_ms`, `t_total_e2e_ms` | Tabla `tab:res_benchmarks_tost`, **Fig. 6a** (barras apiladas) y **Fig. 7a** (regresión + TOST) |
| [`exp7_usable_security_study.csv`](templates_csv/exp7_usable_security_study.csv) | `EXP-7` | `participant_id`, `role`, `condition` (`CHASCA`/`BASELINE_B0`), `order_group` (`AB`/`BA`), `tp_forged`, `fp_benign`, `pin_errors`, `sus_score`, `nasa_tlx_score` | Tabla `tab:res_usable_security` y **Fig. 8** (detección + SUS/NASA-TLX) |

---

## 4. Checklist de Ejecución en Laboratorio y Paquete de Replicación Zenodo

### 4.1 Orden Óptimo de Ejecución
1. **[ ] Congelar entorno y manifiesto:** Registrar commits exactos de `Chaska`, `Killa`, `chaska-webapp`, versión JDK, CPU/RAM de estación Windows y VPS Linux, lector PC/SC y versión middleware PKCS\#11 en `environment_manifest.json`.
2. **[ ] Bloque determinista offline (`EXP-1`, `EXP-3`, `EXP-5`):** Ejecutar primero los bloques sin dependencia de TSA externa; verificar 0 fallos inesperados y guardar salidas crudas + SHA-256.
3. **[ ] Micro-benchmarks locales y comparación vs. $B_{\text{loc}}$ (`EXP-6` parte servidor y DB):** Ejecutar JMH y pruebas de tabla $|\mathcal{L}| \in [10^3, 10^6]$ + carga `k6` en ventana controlada de baja contención en el VPS.
4. **[ ] Bloques con hardware DNIe 3.0 y PKI/TSA real (`EXP-2`, `EXP-4`, `EXP-6` parte cliente/TOST):** Medir en caché OCSP/CRL caliente y documentar latencia TSA RFC 3161 en columna separada (`t_tsa_rfc3161_ms`); exportar los 60 PDFs firmados y validarlos en EU DSS + RENIEC.
5. **[ ] Estudio humano (`EXP-7`):** Solo tras recibir constancia del Comité de Ética UPC; anonimizar identificadores antes de escribir `exp7_usable_security_study.csv`.
6. **[ ] Generación de figuras y llenado de plantilla LaTeX:** Generar **Figs. 6, 7 y 8** en formato PDF vectorial desde los CSV reales mediante script reproducible Python (`matplotlib`/`seaborn`) y completar [`PLANTILLA_RESULTADOS_Y_DISCUSION_IEEE.tex`](PLANTILLA_RESULTADOS_Y_DISCUSION_IEEE.tex).

### 4.2 Estructura del Paquete de Replicación para Zenodo
```text
chasca-replication-package/
├── README.md                        # Instrucciones de reproducción y checksums SHA-256
├── environment_manifest.json        # Hardware, SO, JVM, Docker, PKCS#11 y commits exactos
├── datasets_csv/                    # Los 7 archivos CSV anonimizados de mediciones reales
├── corpus_specs/                    # Generadores sintéticos (sin DNI reales ni documentos privados)
├── analysis_scripts/                # Scripts R/Python para TOST, Holm-Bonferroni, McNemar, Figs. 6-8
└── eu_dss_reports/                  # Reportes JSON/XML anonimizados de conformidad PAdES-LT
```
