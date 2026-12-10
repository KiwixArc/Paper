# Recopilación Experimental Integral de Ch'asca (EXP-1 a EXP-7) para Tesis

Este documento consolida los **7 bloques experimentales reales** ejecutados sobre la plataforma **Ch'asca** (`Chaska` Backend Spring Boot 4.1.1 / Java 21, `KILLAgent v1.0.2` Java 21 / SunPKCS11 y `chaska-webapp` React 19.3.1), detallando **qué evalúa cada experimento, qué demuestra, su valor técnico/científico, los resultados medidos sin interpolación y su trazabilidad a scripts, datasets y figuras**.

---

## 1. Entorno de Ejecución Verificado

| Componente / Entorno | Especificación Real Verificada |
| :--- | :--- |
| **Estación Cliente (Local + Hardware)** | Windows 11 (build `10.0.26200`, 64 bits), Intel Core i9-13900H, 16 GB RAM, Java `21.0.8` LTS, Python `3.14.7`, Docker `28.3.2`, lectora USB PC/SC + DNIe 3.0 físico (`idplug-pkcs11.dll`). |
| **Servidor Remoto (VPS Predeploy)** | Microsoft Azure `Standard D2s v3` (`2 vCPUs`, `8 GiB RAM`, región *Brazil South*), expuesto mediante túnel saliente `cloudflared` (`https://pr-1-api.chaska.lat`) sin puertos TCP entrantes. |
| **Backend (`Chaska`)** | Spring Boot `4.1.1`, Java 21, Apache PDFBox `3.0.8`, Bouncy Castle `1.86`, JJWT `0.12.6`, MySQL InnoDB (`9.4` local / `8.0` contenedor), MinIO (`RELEASE.2026-08-04`, SDK `9.0.4`) en modo Object Lock `COMPLIANCE`. Pruebas unitarias/integración: **`108/108`** aprobadas. |
| **Agente Local (`KILLAgent v1.0.2`)** | Java `21.0.8`, `Java-WebSocket 1.5.7`, Bouncy Castle `1.78.1`, JNA `5.14.0`, FlatLaf `3.5.1`. Pruebas unitarias/integración: **`59/59`** aprobadas. |
| **Frontend (`chaska-webapp`)** | React `19.3.1`, Vite `8.3.6`, TypeScript `6.0.3`, Tailwind CSS `4.3.4`, desplegado en Cloudflare Workers Static Assets. |

---

## 2. Matriz Resumen de Experimentos (EXP-1 a EXP-7)

| Bloque | Invariante | Qué Evalúa | Resultado Principal Medido | Dataset / Script |
| :--- | :---: | :--- | :--- | :--- |
| **EXP-1** | $I_1$ | Seguridad del agente local `wss://127.0.0.1:3000` (CSWSH `Origin`, ablación `signingIntent` Ed25519, memoria y pantalla del PIN). | `ORIGIN_CSWSH`: `22/25` pre-parche $\rightarrow$ **`25/25` (100%)** post-parche; `signingIntent`: **`8/8` (`FULL`)** vs. `6/8` (`NO_INTENT`); `PIN-01` / `PIN-02`: **Pasa** (0 fugas). | `exp1_killagent_adversarial.csv` / `01_run_exp1_killagent.py` |
| **EXP-2** | $I_1$ | Latencia y efectividad del *Kill-Switch* físico ante extracción del DNIe 3.0 por PC/SC. | **`32/32` (100%)** cortes efectivos ($p_{\max} < 9.38\%$); emisión local $t_1$ ($n=31$): **$p_{50}=1.83$~ms**, $p_{95}=3.02$~ms, $p_{99}=3.71$~ms, máx $3.80$~ms ($<10$~ms). | `exp2_killswitch_latency.csv` / `02_run_exp2_killswitch_listener.py` |
| **EXP-3** | $I_3$ | Detección forense en servidor de falsificaciones PDF (A1–A3, *Shadow*, `DocMDP`) + contraste externo. | **`45/45` (`TPR = 100.0%`)**, **`0/50` (`FPR = 0.0%`)**; validadores externos (EU DSS v6, Edge PDFium, Adobe Acrobat DC) fallan en al menos una familia visual o *Shadow*. | `exp3_pdf_forgery_corpus.csv`, `exp3_external_viewers_matrix.csv` / `03_run_exp3_pdf_forgery.py`, `03b_run_exp3_external_viewers.py` |
| **EXP-4** | $I_3$ | Ceremonia E2E real con DNIe 3.0 físico y validación externa PAdES-BASELINE-LT + LTV 2035 en EU DSS v6. | **`17/17` (100%)** válidas hoy y en fecha futura `2035-01-01` (`DSS`: 9 certs, 3 OCSP, 3 CRL); `15/17` (`88.24%`) perfil exacto `PAdES-BASELINE-LT`; firma en chip **$241.21$~ms**. | `exp4_pades_lt_validation.csv`, `exp4_ceremony_latency_breakdown.csv` / `04_e2e_sign_and_benchmark.py` |
| **EXP-5** | $I_4$ | Inmutabilidad anti-DBA (MinIO WORM + MySQL triggers + HMAC v3 + anclas), durabilidad `SIGKILL` y alerta fuera de banda. | WORM y triggers bloquean borrado/edición; `SIGKILL`: **`0/100`** síncronos perdidos vs. `261/500` asíncronos (med. `46.0`); alerta `audit-alerts/` sin mutar la tabla (`626 -> 626`). | `exp5_antidba_worm_durability.csv` / `05_run_exp5_antidba.py` |
| **EXP-6** | $I_4$ | Escalabilidad por tamaño (`0.1–50 MB`), concurrencia (`1–50 VUs`), aislamiento túnel vs. cómputo y verificación HMAC. | Lineal en local ($R^2=0.9985$, `208.01 ms/MB`) y Azure Brasil ($R^2=0.9992$, `327.28 ms/MB`); concurrencia Azure `5.98 req/s` (`viewer-summary`) vs. `75.95 req/s` (`/health`); HMAC 415 filas en `33.59 ms`. | `exp6_jvm_e2e_benchmarks.csv`, `exp6_tunnel_vs_compute_diag.csv` / `06_run_exp6_benchmarks.py` |
| **EXP-7** | $I_1, I_2$ | Cumplimiento estricto RBAC, ABAC (departamento/sensibilidad), *Step-Up* HTTP 428 y validación PKI OCSP/CRL *fail-closed*. | **`72/72` (100.0%)** en 24 vectores ejecutados por triplicado (`GOOD -> 200`; `REVOKED`, `CRL_ONLY_REVOKED`, `UNREACHABLE`, `EXPIRED -> 401`). | `exp7_i2_access_control_ocsp.csv` / `07_run_exp7_i2_access_ocsp.py` |

---

## 3. Detalle por Experimento (Qué Demuestra, Valor y Resultados)

### EXP-1: Seguridad del Agente Local `KILLAgent` y Ablación de `signingIntent`
* **Qué se probó:** Se atacó directamente el servidor WebSocket `wss://127.0.0.1:3000` ($n=43$ ensayos) con: (a) 25 variantes de cabecera `Origin` (dominios externos, subdominios, esquemas HTTP/WS, puertos no autorizados, IPv6, *DNS rebinding*, origen `"null"`, barras finales y espacios laterales); (b) 8 vectores de manipulación de intención (`ALOC`) comparando modo `FULL` (`requireSignedIntent=true`) contra ablación `NO_INTENT`; (c) captura de pantalla Win32 `BitBlt` sobre el teclado PIN activo (`PIN-01`); y (d) volcado de memoria JVM `jcmd GC.heap_dump` (`31.64 MB`) tras cancelar un PIN (`PIN-02`).
* **Resultados exactos:**
  * `ORIGIN_CSWSH`: antes de la remediación se bloquearon `22/25` (`88.0%`), detectándose 3 casos sintácticos aceptados (`https://chaska.lat/` y espacios en `ORIG-10`, `ORIG-13`, `ORIG-14`, archivados en `exp1_killagent_adversarial_pre_patch_22of25.csv`). Tras implementar `StrictHandshakeDraft6455` + `OriginValidator` pre-normalización, se alcanzó **`25/25` (`100.0%`)** de rechazo con `HTTP 404`.
  * `ALOC_SIGNING_INTENT`: **`8/8` (`100.0%`)** bloqueados en `FULL` (firma forjada, corrupción de 1 bit, *replay/nonce*, confusión de operación y algoritmo `none`) frente a **`6/8` (`75.0%`)** en `NO_INTENT` (donde `ALOC-01` y `ALOC-03` abrieron el diálogo de PIN sin autorización criptográfica).
  * `PIN-01` y `PIN-02`: verificaciones binarias aprobadas (`Pasa`, $n=1$ cada una): captura `BitBlt` completamente negra (`WDA_EXCLUDEFROMCAPTURE`) y `0` ocurrencias del PIN en ASCII, UTF-16LE y UTF-16BE dentro del volcado `.hprof`.
* **Qué demuestra y valor para la tesis:** Demuestra empíricamente el ciclo completo de hallazgo de vulnerabilidad + parche verificable en `Origin` (RFC 6454) y prueba mediante ablación que la firma Ed25519 del sobre `signingIntent` es indispensable para impedir que procesos locales no privilegiados ($\mathcal{A}_{\text{loc}}$) induzcan firma ciega (*hash substitution*).

---

### EXP-2: Latencia y Efectividad del *Kill-Switch* Físico PC/SC
* **Qué se probó:** Se ejecutaron $n=32$ extracciones físicas manuales del DNIe 3.0 en la lectora USB PC/SC (30 con reinserción dentro de la ventana de gracia de 60~s y 2 dejando expirar los 60~s hasta verificar rechazo `HTTP 401` en el backend).
* **Resultados exactos:**
  * Efectividad de revocación: **`32/32` (`100.0%`)** cortes exitosos, cota estadística superior por regla de tres $p_{\max} = 3/32 < 9.38\%$.
  * Latencia de emisión local $t_1$ (`SCardGetStatusChange` $\rightarrow$ emisión WebSocket, $n=31$ marcas válidas porque la primera corrida en consola `stderr` precedió al volcado a archivo): **$p_{50} = 1.83$~ms**, $p_{95} = 3.02$~ms, $p_{99} = 3.71$~ms, máximo $3.80$~ms (siempre $< 10$~ms; ver **Fig. 6(b)**).
* **Qué demuestra y valor para la tesis:** Prueba que la presencia física del ciudadano ($\pi(u,t)=1$) no depende de *polling* lento sino de monitoreo por eventos nativos WinSCard ($0\%$ CPU en reposo), cerrando la sesión criptográfica local y la interfaz web en menos de 4~ms ante retiro accidental o malicioso de la tarjeta.

---

### EXP-3: Detección Forense de Falsificaciones PDF y Contraste Externo No Circular
* **Qué se probó:** Se generó un corpus controlado de $95$ documentos PDF (`45` maliciosos en 6 familias: A1 identidad visual discordante, A2 texto y raster `/Stamp`/`/Widget`, A3 sin firma `/Type /Sig`, actualizaciones *Shadow* pre/post firma y violaciones `/Perms /DocMDP`; más `50` PDFs legítimos PAdES-LT simples y multifirma). Adicionalmente, una submuestra representativa de `11` archivos se contrastó contra **tres validadores externos independientes**: API REST oficial de **EU DSS v6**, **Microsoft Edge / Chromium PDFium** y **Adobe Acrobat DC** (inspección interactiva `11/11`).
* **Resultados exactos:**
  * Ch'asca (`PdfSignatureForensicAnalyzer` en ingesta + `viewer-summary`): **`45/45` (`TPR = 100.0%`)** con severidad `CRITICAL` y **`0/50` (`FPR = 0.0%`)**.
  * Contraste externo (`11` muestras en `exp3_external_viewers_matrix.csv`):
    * **Edge/PDFium:** Renderizó los `11/11` archivos sin emitir ninguna advertencia de firma.
    * **EU DSS v6:** Bloqueó solo `MDP-P1-01` (`TOTAL_FAILED`), advirtió en *Shadow* (`BBB_FC_DSCNUOM_ANS`), reportó `NO_SIGNATURE_DETECTED` en A3 y devolvió `crypto_intact=TRUE` sin alerta de suplantación en A1 y A2.
    * **Adobe Acrobat DC:** No mostró banner en `A3-ESIG-01` / `A3-RST-01` (`NO_SIG_BANNER`) y mostró check verde (`GREEN_VALID_SIG`) en `SHD-MID-01` (ataque *Shadow* intermedio).
* **Qué demuestra y valor para la tesis:** Evita el sesgo de evaluación circular ("juez y parte") demostrando empíricamente que tanto visores de navegador (PDFium) como validadores estándar (EU DSS v6 y Acrobat DC) dejan pasar falsificaciones visuales A1–A3 o *Shadow* intermedios que el análisis estructural en servidor de Ch'asca intercepta al 100%.

---

### EXP-4: Ceremonia Completa PAdES-BASELINE-LT con DNIe 3.0 Físico y Desglose por Fases
* **Qué se probó:** Se ejecutaron $n=17$ ceremonias reales de punta a punta con el DNIe 3.0 físico (`12` PDFs de `0.1 MB` y `5` PDFs de `1.0 MB`), midiendo cada fase mediante cabeceras W3C `Server-Timing` y logs de `CryptoService` (`pkcs11SessionMs`, `chipRsaSignMs`), y validando cada PDF firmado resultante contra la API REST oficial de **EU DSS v6** tanto en fecha actual como simulada al año **`2035-01-01`** (longevidad LTV).
* **Resultados exactos:**
  * Validación EU DSS v6 (`exp4_pades_lt_validation.csv`): cada PDF incorporó en `/DSS` exactamente **`9` certificados, `3` respuestas OCSP y `3` listas CRL**. **`17/17` (`100.0%`)** resultaron criptográficamente válidas hoy y en `2035-01-01` (`eu_dss_crypto_valid=TRUE`, `future_date_ltv_crypto_valid=TRUE`), y **`15/17` (`88.24%`)** obtuvieron clasificación exacta **`PAdES-BASELINE-LT`** (las 2 primeras muestras devolvieron `PDF-NOT-ETSI` manteniendo validez criptográfica completa).
  * Desglose de latencia sin espera humana (`exp4_ceremony_latency_breakdown.csv`, $n=17$, ver **Fig. 3**):
    * `pdfbox_prep` + `signingIntent`: mediana **`8.62 ms`**
    * Apertura de sesión PKCS#11: mediana **`919.58 ms`** (incluye firma RSA-2048 en chip DNIe 3.0: mediana **`241.21 ms`**, IQR `237.05–243.43 ms`)
    * Validación OCSP/CRL: mediana **`91.45 ms`** (primer arranque frío `3241.90 ms`)
    * Sellado TSA RFC 3161 (DigiCert): mediana **`252.01 ms`**
    * Construcción CMS + `/DSS` + MinIO WORM: mediana **`699.97 ms`**
    * Ceremonia total sin espera humana: mediana **`1703.35 ms`** (`1692.33 ms` en régimen tibio $n=16$).
* **Qué demuestra y valor para la tesis:** Aporta evidencia primaria rara en la literatura: latencia real medida sobre silicio de un DNIe 3.0 peruano (`~241 ms` por operación RSA-2048) integrada en un flujo estándar `PAdES-BASELINE-LT` verificado por un validador europeo independiente con vigencia proyectada a 10 años.

---

### EXP-5: Durabilidad Anti-DBA, Tolerancia a `SIGKILL` y Alerta Forense Fuera de Banda
* **Qué se probó:** Se sometió la persistencia dual ($n=21$ pruebas) a ataques con privilegios de administrador (`MINIO_ROOT` sobre S3, `UPDATE`/`DELETE` y `DROP TRIGGER` en MySQL), truncamiento de cola (`k = 1, 5, 16, 100` con $N=100$ y $N=1$), terminación abrupta `SIGKILL` (`kill -9`) sobre eventos críticos síncronos (`LOGIN_FAILED_PIN`, 5 ciclos $\times$ 20 = 100) frente a eventos asíncronos en cola RAM (`DOC_VIEWED`, 5 ciclos $\times$ 100 = 500), y verificación tras corrupción de fila (`logId=314`).
* **Resultados exactos:**
  * MinIO WORM `COMPLIANCE` bloqueó el borrado S3 raíz; los disparadores MySQL bloquearon `UPDATE`/`DELETE` (`ERROR 1644`).
  * Sin disparadores, `IntegrityVerificationServiceImpl` detectó `CORRUPTED_ROW` (`logId` 208/209) y `TAIL_TRUNCATION_OR_REPLACEMENT` para $k \in \{16, 100\}$ ($N=100$) y $k=1$ ($N=1$), mientras $k=5$ ($N=100$) ilustró la ventana residual teórica $N-1$.
  * Bajo `SIGKILL`: **`0/100` eventos críticos síncronos perdidos** (`5/5` cadenas `VERIFIED_INTACT`) frente a **`261/500` eventos asíncronos perdidos** en búfer RAM (`{57, 44, 46, 74, 40}`, mediana `46.0`), sin corromper la cadena persistida.
  * Alerta fuera de banda (`OOB_TAMPER_NO_CONTAMINATION`): ante la fila `314` alterada, emitió alerta firmada en `audit-alerts/` manteniendo exactamente **`626 -> 626` filas** en MySQL.
* **Qué demuestra y valor para la tesis:** Cuantifica con rigor el compromiso entre rendimiento asíncrono y durabilidad síncrona ante `SIGKILL`, y demuestra que la auditoría forense de Ch'asca no contamina la evidencia comprometida ni siquiera bajo $\mathcal{A}_{\text{DBA}}$.

---

### EXP-6: Escalabilidad por Tamaño, Concurrencia y Cuello de Botella (Local vs. Azure Brasil)
* **Qué se probó:** Benchmarks JVM post-calentamiento comparando ejecución local (`jvm=1`) frente al despliegue remoto en **Azure `Standard D2s v3` (`2 vCPUs`, `8 GiB RAM`, `Brazil South`)** tras Cloudflare Tunnel (`jvm=2`): (a) escalado `UPLOAD_VIEWER_SCALING` en `0.1, 1, 5, 20, 50 MB` ($n=15$ local; $n=10$ Azure); (b) concurrencia `CONCURRENCY_READ` sobre `GET /viewer-summary` (`1, 10, 25, 50 VUs` local; `1, 10, 25 VUs` Azure); (c) diagnóstico aislado `GET /api/v1/health` (`exp6_tunnel_vs_compute_diag.csv`); y (d) verificación HMAC de 415 filas.
* **Resultados exactos:**
  * **Escalado lineal (`0.1 -> 50 MB`, Fig. 6(a)):**
    * Local: de `178.80 ms` (`0.1 MB`) a `10536.43 ms` (`50 MB`), pendiente **`208.01 ms/MB`**, intercepto `252.17 ms`, **$R^2 = 0.99847$** ($p = 2.55 \times 10^{-5}$).
    * Azure D2s v3 Brasil: de `1129.80 ms` (`0.1 MB`) a `17642.33 ms` (`50 MB`), pendiente **`327.28 ms/MB`**, intercepto `1382.73 ms`, **$R^2 = 0.99915$** ($p = 1.05 \times 10^{-5}$).
  * **Concurrencia (`GET /viewer-summary` 1 MB, Fig. 7):**
    * Local: `7.82 req/s` (`1 VU`) $\rightarrow$ **`168.87 req/s`** (`25 VUs`, $p_{50}=124.54$~ms) $\rightarrow$ `144.28 req/s` (`50 VUs`).
    * Azure D2s v3: `1.81 req/s` (`1 VU`) $\rightarrow$ **`5.98 req/s`** (`10 VUs`, $p_{50}=1646.01$~ms) $\rightarrow$ `5.94 req/s` (`25 VUs`, saturación CPU).
    * Diagnóstico `/health` en Azure tras el mismo túnel Cloudflare: **`75.95 req/s`** a `25 VUs` ($p_{50}=316.10$~ms).
  * **Auditoría HMAC (415 filas, local):** mediana **`33.59 ms`** (IC95 `[26.31, 46.92]`, $p_{95}=50.23$~ms, $n=15$).
* **Qué demuestra y valor para la tesis:** Prueba que el túnel Cloudflare no es el cuello de botella (`75.95 req/s` en `/health`), sino las 2~vCPUs ejecutando 3 lecturas S3 + 2 análisis PDFBox por cada `viewer-summary` (`5.98 req/s`), justificando técnicamente la caché por `sha256_digest` y dimensionando la capacidad real del nodo para una ONG.

---

### EXP-7: Control Contextual RBAC/ABAC, *Step-Up* y PKI *Fail-Closed*
* **Qué se probó:** Se ejecutaron $24$ vectores de autorización y revocación por triplicado ($n=72$ ensayos) sobre los endpoints reales del backend: escalamiento vertical RBAC, acceso horizontal inter-expediente, aislamiento ABAC por departamento y nivel de sensibilidad, disparo de *Step-Up* por PIN (`HTTP 428` vs. `200`), revocación de sesión (`HTTP 401`) y validación OCSP/CRL frente a una CA de laboratorio (`GOOD`, `REVOKED`, `CRL_ONLY_REVOKED`, `UNREACHABLE` y `EXPIRED`).
* **Resultados exactos:**
  * Cobertura total: **`72/72` (`100.0%`)** de cumplimiento estricto (`ABAC_DEPARTMENT` `9/9`, `ABAC_SENSITIVITY` `6/6`, `RBAC_HORIZONTAL` `12/12`, `RBAC_VERTICAL` `18/18`, `STEP_UP_REAUTH` `6/6`, `SESSION_REVOCATION` `3/3`, `PKI_REVOCATION_FAIL_CLOSED` `18/18`, medianas entre `13.39 ms` y `34.10 ms`).
* **Qué demuestra y valor para la tesis:** Demuestra que las políticas híbridas RBAC+ABAC y la validación PKI *fail-closed* (incluyendo caída del respondedor OCSP y revocación solo vía CRL) operan en producción real sin degradar la latencia por encima de ~34~ms.

---

## 4. Cómo Incorporar Esta Evidencia en la Tesis
1. **Capítulo de Metodología / Diseño Experimental:** Referenciar la Tabla de Matriz Resumen (Sección 2) y el entorno Azure `Standard D2s v3` + estación DNIe 3.0 (Sección 1).
2. **Capítulo de Resultados:** Insertar directamente las subsecciones `EXP-1` a `EXP-7` junto con las figuras vectoriales ubicadas en `protocolo_experimental/figs/`:
   * `fig3_exp4_ceremony_breakdown.pdf` (desglose de ceremonia DNIe 3.0)
   * `fig6_latency_breakdown_killswitch_ecdf.pdf` (regresión lineal `0.1–50 MB` y ECDF *Kill-Switch*)
   * `fig7_concurrency_local_vs_vps.pdf` (concurrencia local vs. Azure + línea base `/health`)
3. **Capítulo de Discusión y Limitaciones:** Destacar explícitamente: (a) la sustitución de TSA gratuita (DigiCert/FreeTSA) por una TSA acreditada ante INDECOPI/IOFE en producción; (b) la envolvente objetivo para ONG (6 unidades orgánicas, 7 perfiles, 4 roles, 20–60 colaboradores); (c) la optimización futura de `viewer-summary` mediante caché por `sha256_digest` y *transactional outbox* para eventos asíncronos; y (d) el diferimiento del estudio de usabilidad SUS/NASA-TLX con participantes reales sujeto a Comité de Ética.
