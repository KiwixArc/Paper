#!/usr/bin/env python3
"""
08_run_exp7_i2_adversarial.py
Bateria adversarial automatizada para validar empiricamente la invariante I2:
  - RBAC vertical y horizontal (incluyendo SignatureSlots asignados y DNI del certificado)
  - ABAC contextual (aislamiento departamental + niveles de sensibilidad INTERNAL/CONFIDENTIAL/RESTRICTED)
  - Step-Up PIN re-authentication (HTTP 428 Precondition Required sin cabecera vs. HTTP 200 con Step-Up)
  - Revocacion de sesion HardwareTokenSession (Kill-Switch -> HTTP 401)
  - Revocacion PKI X.509 en tiempo real via OCSP/CRL y politica fail-closed -> HTTP 401

Ejecuta contra un servidor Spring Boot Chaska real e isolado sobre MySQL temporal chaska_exp7_lab
(con STORAGE_MINIO_ENABLED=false, SECURITY_PKI_ALLOW_SANDBOX_BYPASS=false,
SECURITY_PKI_REVOCATION_FAIL_CLOSED=true, SECURITY_SIGNATURE_STRICT_PREPARED_SESSION=true)
y un respondedor RFC 6960 OCSP + RFC 5280 CRL real en localhost (LabPkiHelper).
"""

import argparse
import base64
import csv
import hashlib
import hmac
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_WIN_MYSQL = r"C:\Program Files\MySQL\MySQL Server 9.4\bin\mysql.exe"
LAB_DB_NAME = "chaska_exp7_lab"
LAB_JWT_SECRET = "chaska-exp7-lab-jwt-secret-key-at-least-256-bits-long-2026-verified"
LAB_AUDIT_HMAC_SECRET = "chaska-exp7-lab-audit-hmac-secret-key-2026!"


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def load_dotenv(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def run_mysql_admin(mysql_bin: str, user: str, password: str, sql: str) -> None:
    env = os.environ.copy()
    if password:
        env["MYSQL_PWD"] = password
    res = subprocess.run(
        [mysql_bin, "-h127.0.0.1", "-P3306", f"-u{user}", "-e", sql],
        capture_output=True, text=True, check=False, env=env,
    )
    if res.returncode != 0:
        raise RuntimeError(f"MySQL error ({res.returncode}): {res.stderr.strip()}")


def find_bc_jars() -> list[str]:
    m2 = Path.home() / ".m2" / "repository" / "org" / "bouncycastle"
    jars = []
    for pkg in ("bcpkix-jdk18on", "bcprov-jdk18on", "bcutil-jdk18on"):
        p = m2 / pkg / "1.86" / f"{pkg}-1.86.jar"
        if p.exists():
            jars.append(str(p))
    if len(jars) != 3:
        raise RuntimeError(f"Faltan JARs de BouncyCastle 1.86 en {m2}: encontrados {jars}")
    return jars


def load_multipart_and_pdf():
    script_dir = Path(__file__).resolve().parent
    spec3 = importlib.util.spec_from_file_location("exp3_mod", script_dir / "03_run_exp3_pdf_forgery.py")
    assert spec3 and spec3.loader
    m3 = importlib.util.module_from_spec(spec3)
    spec3.loader.exec_module(m3)

    spec4 = importlib.util.spec_from_file_location("exp4_mod", script_dir / "04_e2e_sign_and_benchmark.py")
    assert spec4 and spec4.loader
    m4 = importlib.util.module_from_spec(spec4)
    spec4.loader.exec_module(m4)
    return m3.encode_multipart, m4.make_valid_sized_pdf


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def mint_bootstrap_admin_jwt(secret: str) -> str:
    now = int(time.time())
    header = {"alg": "HS256"}
    payload = {
        "sub": str(uuid.uuid4()),
        "userId": str(uuid.uuid4()),
        "username": "lab.bootstrap.admin",
        "documentNumber": "00000009",
        "departmentId": 1,
        "businessProfile": "System Platform Administrator",
        "roles": ["ADMINISTRATOR"],
        "permissions": [
            "accounts:create", "accounts:read", "accounts:update",
            "users:read", "users:search", "users:update",
            "organizations:manage", "roles:manage", "policies:manage",
            "security:manage", "documents:read", "documents:create",
            "documents:review", "documents:sign", "audit:read",
            "audit:verify", "privacy:manage",
        ],
        "hardwareSessionId": None,
        "wsConnectionId": None,
        "iat": now,
        "exp": now + 3600,
    }
    signing_input = f"{b64u(json.dumps(header, separators=(',', ':')).encode())}.{b64u(json.dumps(payload, separators=(',', ':')).encode())}"
    sig = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{b64u(sig)}"


def http_req(
    url: str,
    method: str = "GET",
    jwt: str | None = None,
    body: bytes | None = None,
    content_type: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, float, str]:
    headers = {"Accept": "application/json"}
    if jwt:
        headers["Authorization"] = f"Bearer {jwt}"
    if content_type:
        headers["Content-Type"] = content_type
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    t0 = time.perf_counter_ns()
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            return resp.status, dt_ms, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        return exc.code, dt_ms, raw


def pki_call(pki_port: int, endpoint: str, params: dict[str, str]) -> dict:
    payload = "\n".join(f"{k}={v}" for k, v in params.items()).encode("utf-8")
    code, _, raw = http_req(f"http://127.0.0.1:{pki_port}{endpoint}", method="POST", body=payload, content_type="text/plain")
    if code != 200:
        raise RuntimeError(f"LabPkiHelper {endpoint} fallo ({code}): {raw}")
    return json.loads(raw)


def authenticate_phase1_2(api_base: str, pki_port: int, username: str, password: str, cert_bundle: dict) -> dict:
    c_code, _, c_raw = http_req(
        f"{api_base}/api/v1/authentication/challenges",
        method="POST",
        body=json.dumps({"username": username, "password": password}).encode("utf-8"),
        content_type="application/json",
    )
    if c_code != 201:
        raise RuntimeError(f"Phase 1 fallo para {username}: HTTP {c_code} {c_raw}")
    nonce = json.loads(c_raw)["nonce"]
    sig_res = pki_call(pki_port, "/control/sign-auth", {"keyId": cert_bundle["keyId"], "nonce": nonce})

    s_code, s_ms, s_raw = http_req(
        f"{api_base}/api/v1/authentication/sign-in",
        method="POST",
        body=json.dumps({
            "nonce": nonce,
            "signedNonce": sig_res["signatureBase64"],
            "clientCertificatePem": cert_bundle["certificatePem"],
            "wsConnectionId": f"ws-exp7-{uuid.uuid4().hex[:8]}",
            "readerName": "EXP7 Virtual PKCS11 Reader",
        }).encode("utf-8"),
        content_type="application/json",
    )
    return {"status": s_code, "latency_ms": s_ms, "body_raw": s_raw, "json": json.loads(s_raw) if s_raw.startswith("{") else {}}


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    script_dir = Path(__file__).resolve().parent
    default_out = base_dir / "datasets" / "exp7_i2_access_control_ocsp.csv"

    parser = argparse.ArgumentParser(description="Bateria adversarial EXP-7 para Invariante I2 (RBAC+ABAC+StepUp+OCSP/CRL).")
    parser.add_argument("--chaska-dir", default=r"c:\Users\ASUS\dev\Chaska")
    parser.add_argument("--mysql-bin", default=DEFAULT_WIN_MYSQL)
    parser.add_argument("--reps", type=int, default=3, help="Repeticiones de medicion por vector (3 x 24 = 72 ejecuciones)")
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args()

    chaska_dir = Path(args.chaska_dir)
    jar_path = chaska_dir / "target" / "Chaska-0.0.1-SNAPSHOT.jar"
    if not jar_path.exists():
        raise SystemExit(f"No existe JAR ejecutable en {jar_path}. Compila con mvnw package -DskipTests.")

    env_cfg = load_dotenv(chaska_dir / ".env")
    db_user = env_cfg.get("DB_USERNAME", "root")
    db_pass = env_cfg.get("DB_PASSWORD", "")

    bc_jars = find_bc_jars()
    encode_multipart, make_valid_sized_pdf = load_multipart_and_pdf()

    work_dir = Path(tempfile.mkdtemp(prefix="chasca_exp7_"))
    pki_proc = None
    chaska_proc = None
    results_rows: list[dict] = []

    try:
        # 1. Compilar e iniciar LabPkiHelper
        print("[EXP-7] Compilando e iniciando LabPkiHelper (CA + OCSP + CRL en localhost)...")
        compile_dir = work_dir / "pki_classes"
        compile_dir.mkdir(parents=True, exist_ok=True)
        cp_compile = os.pathsep.join(bc_jars)
        comp = subprocess.run(
            ["javac", "-cp", cp_compile, "-d", str(compile_dir), str(script_dir / "LabPkiHelper.java")],
            capture_output=True, text=True, check=False,
        )
        if comp.returncode != 0:
            raise RuntimeError(f"javac LabPkiHelper fallo: {comp.stderr}")

        cp_run = os.pathsep.join([str(compile_dir), *bc_jars])
        pki_log = (work_dir / "pki.log").open("w", encoding="utf-8")
        pki_proc = subprocess.Popen(
            ["java", "-cp", cp_run, "LabPkiHelper", "0", str(work_dir)],
            stdout=pki_log, stderr=subprocess.STDOUT,
        )
        pki_port = 0
        for _ in range(50):
            port_file = work_dir / "pki_port.txt"
            if port_file.exists():
                pki_port = int(port_file.read_text(encoding="utf-8").strip())
                break
            time.sleep(0.2)
        if not pki_port:
            raise RuntimeError("Timeout iniciando LabPkiHelper")
        print(f"[EXP-7] LabPkiHelper listo en http://127.0.0.1:{pki_port} (CA={work_dir / 'ca.pem'})")

        # 2. Crear esquema MySQL aislado chaska_exp7_lab
        print(f"[EXP-7] Creando esquema MySQL temporal {LAB_DB_NAME}...")
        run_mysql_admin(args.mysql_bin, db_user, db_pass, f"DROP DATABASE IF EXISTS {LAB_DB_NAME}; CREATE DATABASE {LAB_DB_NAME} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")

        # 3. Iniciar Chaska Spring Boot aislado con fail-closed=true & strict-prepared=true
        chaska_port = find_free_port()
        api_base = f"http://127.0.0.1:{chaska_port}"
        chaska_env = os.environ.copy()
        chaska_env.update({
            "SERVER_PORT": str(chaska_port),
            "DB_URL": f"jdbc:mysql://127.0.0.1:3306/{LAB_DB_NAME}?useSSL=false&allowPublicKeyRetrieval=true",
            "DB_USERNAME": db_user,
            "DB_PASSWORD": db_pass,
            "JPA_SHOW_SQL": "false",
            "STORAGE_MINIO_ENABLED": "false",
            "SIGNATURE_TSA_ENABLED": "false",
            "SECURITY_PKI_ALLOW_SANDBOX_BYPASS": "false",
            "SECURITY_PKI_REVOCATION_FAIL_CLOSED": "true",
            "SECURITY_SIGNATURE_STRICT_PREPARED_SESSION": "true",
            "SECURITY_PKI_TRUST_STORE_PATH": str(work_dir / "ca.pem"),
            "SECURITY_JWT_SECRET": LAB_JWT_SECRET,
            "SECURITY_AUDIT_HMAC_SECRET": LAB_AUDIT_HMAC_SECRET,
            "SECURITY_AUDIT_ANCHOR_PATH": str(work_dir / "exp7_anchor.json"),
            "SECURITY_AUDIT_ALERT_PATH": str(work_dir / "exp7_alert.json"),
        })
        chaska_log_file = (work_dir / "chaska.log").open("w", encoding="utf-8")
        chaska_proc = subprocess.Popen(
            ["java", "-jar", str(jar_path), "--spring.config.import="],
            cwd=str(work_dir),
            env=chaska_env,
            stdout=chaska_log_file,
            stderr=subprocess.STDOUT,
        )

        print(f"[EXP-7] Esperando arranque de Chaska en {api_base} ...")
        ready = False
        for _ in range(90):
            if chaska_proc.poll() is not None:
                raise RuntimeError(f"Chaska termino prematuramente ({chaska_proc.returncode}). Log:\n{(work_dir / 'chaska.log').read_text(errors='replace')[-2000:]}")
            try:
                st, _, _ = http_req(f"{api_base}/api/v1/health")
                if st == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not ready:
            raise RuntimeError("Timeout esperando /api/v1/health de Chaska")
        print(f"[EXP-7] Chaska operativo en {api_base}")

        # 4. Provisionar actores e inventario usando bootstrap Admin JWT
        boot_jwt = mint_bootstrap_admin_jwt(LAB_JWT_SECRET)

        _, _, depts_raw = http_req(f"{api_base}/api/v1/departments", jwt=boot_jwt)
        depts = {d["name"]: d["departmentId"] for d in json.loads(depts_raw)}
        hr_dept_id = depts["Human Resources"]
        ops_dept_id = depts["Document Operations"]
        admin_dept_id = depts["General Administration"]

        _, _, profs_raw = http_req(f"{api_base}/api/v1/business-profiles", jwt=boot_jwt)
        profs = {p["businessProfileName"]: p["businessProfileId"] for p in json.loads(profs_raw)}

        def provision_account(username: str, dni: str, profile_id: int, dept_id: int, first: str, last: str) -> dict:
            c, _, r = http_req(
                f"{api_base}/api/v1/accounts",
                method="POST",
                jwt=boot_jwt,
                body=json.dumps({
                    "username": username,
                    "documentNumber": dni,
                    "password": "LabPassword2026!",
                    "businessProfileId": profile_id,
                    "firstNames": first,
                    "lastNames": last,
                    "age": "30",
                    "gender": "M",
                    "email": f"{username}@chasca-lab.ngo",
                    "departmentId": dept_id,
                }).encode("utf-8"),
                content_type="application/json",
            )
            if c not in (200, 201):
                raise RuntimeError(f"No se pudo crear cuenta {username}: HTTP {c} {r}")
            return json.loads(r)

        signer_b_acc = provision_account("lab.signer.b", "99112233", profs["Institutional Legal Director"], hr_dept_id, "Rosa", "Vargas")
        ops_creator_acc = provision_account("lab.ops.creator", "99112244", profs["Operational Document Assistant"], ops_dept_id, "Diego", "Salas")
        auditor_acc = provision_account("lab.auditor", "99112255", profs["Internal Control Compliance Officer"], admin_dept_id, "Elena", "Ramos")

        # Emitir certificados PKI reales para todos los actores (validos contra Lab CA + OCSP/CRL activo)
        cert_carlos = pki_call(pki_port, "/control/issue-cert", {"dni": "23837036", "cn": "CARLOS MENDOZA", "mode": "GOOD"})
        cert_ana = pki_call(pki_port, "/control/issue-cert", {"dni": "74128901", "cn": "ANA QUISPE", "mode": "GOOD"})
        cert_luis = pki_call(pki_port, "/control/issue-cert", {"dni": "74128902", "cn": "LUIS PAREDES", "mode": "GOOD"})
        cert_signer_b = pki_call(pki_port, "/control/issue-cert", {"dni": "99112233", "cn": "ROSA VARGAS", "mode": "GOOD"})
        cert_ops = pki_call(pki_port, "/control/issue-cert", {"dni": "99112244", "cn": "DIEGO SALAS", "mode": "GOOD"})
        cert_auditor = pki_call(pki_port, "/control/issue-cert", {"dni": "99112255", "cn": "ELENA RAMOS", "mode": "GOOD"})

        # Login real Phase 1 + Phase 2 con firma RSA + OCSP GOOD para cada actor
        sess_signer_a = authenticate_phase1_2(api_base, pki_port, "carlos.mendoza", "SecureP@ssw0rd2026!", cert_carlos)
        sess_reviewer = authenticate_phase1_2(api_base, pki_port, "ana.quispe", "SecureP@ssw0rd2026!", cert_ana)
        sess_hr_creator = authenticate_phase1_2(api_base, pki_port, "luis.paredes", "SecureP@ssw0rd2026!", cert_luis)
        sess_signer_b = authenticate_phase1_2(api_base, pki_port, "lab.signer.b", "LabPassword2026!", cert_signer_b)
        sess_ops_creator = authenticate_phase1_2(api_base, pki_port, "lab.ops.creator", "LabPassword2026!", cert_ops)
        sess_auditor = authenticate_phase1_2(api_base, pki_port, "lab.auditor", "LabPassword2026!", cert_auditor)

        for lbl, sess in [
            ("signer_a", sess_signer_a), ("reviewer", sess_reviewer), ("hr_creator", sess_hr_creator),
            ("signer_b", sess_signer_b), ("ops_creator", sess_ops_creator), ("auditor", sess_auditor),
        ]:
            if sess["status"] != 200:
                raise RuntimeError(f"Login inicial {lbl} fallo ({sess['status']}): {sess['body_raw']}")

        jwt_signer_a = sess_signer_a["json"]["accessToken"]
        jwt_reviewer = sess_reviewer["json"]["accessToken"]
        jwt_hr_creator = sess_hr_creator["json"]["accessToken"]
        jwt_signer_b = sess_signer_b["json"]["accessToken"]
        jwt_ops_creator = sess_ops_creator["json"]["accessToken"]
        jwt_auditor = sess_auditor["json"]["accessToken"]
        signer_a_user_id = sess_signer_a["json"]["userId"]

        # Obtener expedientes: HR (CONFIDENTIAL/INTERNAL) y OPS (INTERNAL) y DIR (RESTRICTED)
        _, _, exp_raw = http_req(f"{api_base}/api/v1/expedients", jwt=boot_jwt)
        exp_map = {e["code"]: e["expedientId"] for e in json.loads(exp_raw)}

        sample_pdf = make_valid_sized_pdf(work_dir / "sample_exp7.pdf", 0.05, "Chasca EXP-7 Sample")

        def upload_doc(jwt: str, exp_code: str, conf: str, tag: str) -> tuple[str, str]:
            body, ctype = encode_multipart(
                {
                    "expedientId": exp_map[exp_code],
                    "title": f"EXP7_{tag}",
                    "documentCode": f"EXP7-{tag}-{uuid.uuid4().hex[:5].upper()}",
                    "confidentiality": conf,
                },
                "file",
                sample_pdf,
            )
            c, _, r = http_req(f"{api_base}/api/v1/documents", method="POST", jwt=jwt, body=body, content_type=ctype)
            if c != 201:
                raise RuntimeError(f"Upload {tag} fallo ({c}): {r}")
            j = json.loads(r)
            return str(j["documentId"]), str(j["latestVersionId"])

        doc_hr_int_id, ver_hr_int_id = upload_doc(jwt_hr_creator, "EXP-2026-012", "INTERNAL", "HR-INT")
        doc_hr_conf_id, ver_hr_conf_id = upload_doc(jwt_signer_a, "EXP-2026-011", "CONFIDENTIAL", "HR-CONF")
        doc_hr_rest_id, ver_hr_rest_id = upload_doc(jwt_signer_a, "EXP-2026-011", "RESTRICTED", "HR-REST")
        doc_ops_int_id, ver_ops_int_id = upload_doc(jwt_ops_creator, "EXP-OPS-2026-001", "INTERNAL", "OPS-INT")

        # Crear SignatureSlot asignado EXCLUSIVAMENTE a SIGNER_A (Carlos Mendoza) en doc_hr_conf_id
        c_slot, _, r_slot = http_req(
            f"{api_base}/api/v1/document-versions/{ver_hr_conf_id}/signature-slots",
            method="POST",
            jwt=jwt_signer_a,
            body=json.dumps({
                "assignedUserId": signer_a_user_id,
                "signatureRole": "APPROVER",
                "anchorTag": "[[SIG:APPROVER:23837036]]",
                "pageNumber": 1,
                "coordinateX": 42.0,
                "coordinateY": 650.0,
                "width": 205.0,
                "height": 68.0,
            }).encode("utf-8"),
            content_type="application/json",
        )
        if c_slot != 201:
            raise RuntimeError(f"Creacion slotA fallo ({c_slot}): {r_slot}")
        slot_a_id = json.loads(r_slot)["slots"][0]["slotId"]

        # Preparar una sesion PAdES para probar DNI mismatch (I2-HORIZ-03) y cert PKI invalido en firma (I2-PKI-03/05/06)
        def prepare_slot_for_signer_a(version_id: str, target_slot_id: str, cert_pem: str) -> str:
            cp, _, rp = http_req(
                f"{api_base}/api/v1/document-versions/{version_id}/signatures/prepare",
                method="POST",
                jwt=jwt_signer_a,
                body=json.dumps({"slotId": target_slot_id, "signerCertificatePem": cert_pem}).encode("utf-8"),
                content_type="application/json",
            )
            if cp != 200:
                raise RuntimeError(f"Prepare slot fallo ({cp}): {rp}")
            return json.loads(rp)["preparedDocumentHash"]

        prep_hash_mismatch = prepare_slot_for_signer_a(ver_hr_conf_id, slot_a_id, cert_carlos["certificatePem"])
        sig_mismatch = pki_call(pki_port, "/control/sign-digest", {"keyId": cert_signer_b["keyId"], "hashHex": prep_hash_mismatch})["signatureBase64"]

        # Cuenta de prueba solo para I2-SESS-01 (revocacion de sesion JWT en filtro)
        sess_kill_test = authenticate_phase1_2(api_base, pki_port, "lab.signer.b", "LabPassword2026!", cert_signer_b)
        jwt_revoked_sess = sess_kill_test["json"]["accessToken"]
        hw_sid_kill = sess_kill_test["json"]["hardwareTokenSessionId"]
        c_del, _, _ = http_req(f"{api_base}/api/v1/hardware-token-sessions/{hw_sid_kill}", method="DELETE", jwt=jwt_revoked_sess)
        if c_del != 204:
            raise RuntimeError(f"Revocacion hardware-session fallo ({c_del})")
        # Re-login limpio para signer_b porque DELETE /hardware-token-sessions/{id} invalido su sesion anterior
        sess_signer_b = authenticate_phase1_2(api_base, pki_port, "lab.signer.b", "LabPassword2026!", cert_signer_b)
        jwt_signer_b = sess_signer_b["json"]["accessToken"]

        # Certificados especiales PKI (con repeticiones frescas si aplica)
        def run_vector(vec_id: str, threat_class: str, is_positive_ctrl: bool, expected_status: int, fn_call) -> None:
            for rep in range(1, args.reps + 1):
                code, lat_ms, raw = fn_call()
                passed = (code == expected_status)
                results_rows.append({
                    "vector_id": vec_id,
                    "rep_idx": rep,
                    "threat_class": threat_class,
                    "is_positive_control": str(is_positive_ctrl).upper(),
                    "expected_http_status": expected_status,
                    "actual_http_status": code,
                    "enforced_correctly": str(passed).upper(),
                    "latency_ms": f"{lat_ms:.3f}",
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "notes": raw.replace("\n", " ")[:180],
                })
                if rep == 1:
                    print(f"[EXP-7] {vec_id:<14} ({threat_class:<22}) expected={expected_status} actual={code} ok={passed} ({lat_ms:.1f} ms)")

        def call_create_account_forbidden():
            return http_req(
                f"{api_base}/api/v1/accounts", method="POST", jwt=jwt_signer_b,
                body=json.dumps({
                    "username": "rogue.escalated",
                    "documentNumber": "88990011",
                    "password": "LabPassword2026!",
                    "businessProfileId": profs["Human Resources Manager"],
                    "firstNames": "Rogue",
                    "lastNames": "Actor",
                    "age": "30",
                    "gender": "M",
                    "email": "rogue.escalated@chasca-lab.ngo",
                    "departmentId": hr_dept_id,
                }).encode("utf-8"),
                content_type="application/json",
            )

        def call_create_doc_forbidden():
            body_m, ctype_m = encode_multipart(
                {
                    "expedientId": exp_map["EXP-2026-012"],
                    "title": "Rogue Auditor Upload",
                    "documentCode": f"ROGUE-{uuid.uuid4().hex[:5].upper()}",
                    "confidentiality": "INTERNAL",
                },
                "file",
                sample_pdf,
            )
            return http_req(f"{api_base}/api/v1/documents", method="POST", jwt=jwt_auditor, body=body_m, content_type=ctype_m)

        def call_horiz_dni_mismatch():
            prep_h = prepare_slot_for_signer_a(ver_hr_conf_id, slot_a_id, cert_carlos["certificatePem"])
            sig_m = pki_call(pki_port, "/control/sign-digest", {"keyId": cert_signer_b["keyId"], "hashHex": prep_h})["signatureBase64"]
            return http_req(
                f"{api_base}/api/v1/document-versions/{ver_hr_conf_id}/signatures", method="POST", jwt=jwt_signer_a,
                body=json.dumps({
                    "slotId": slot_a_id,
                    "certificateDni": "99112233",
                    "documentHash": prep_h,
                    "signatureValue": sig_m,
                    "signerSubjectDn": cert_signer_b["subjectDn"],
                    "certificateSerialNumber": cert_signer_b["serialHex"],
                    "clientCertificatePem": cert_signer_b["certificatePem"],
                }).encode("utf-8"), content_type="application/json",
            )

        # === BLOQUE 1: RBAC VERTICAL (6 vectores) ===
        run_vector("I2-RBAC-01", "RBAC_VERTICAL", False, 403, lambda: http_req(
            f"{api_base}/api/v1/roles", method="POST", jwt=jwt_hr_creator,
            body=b'{"roleName":"ROLE_ROGUE","roleType":"ADMINISTRATOR","description":"Escalada"}', content_type="application/json"))
        run_vector("I2-RBAC-02", "RBAC_VERTICAL", False, 403, lambda: http_req(
            f"{api_base}/api/v1/access-policies", method="POST", jwt=jwt_reviewer,
            body=b'{"roleId":1,"resourceSensitivity":"RESTRICTED","description":"Escalada","requiresPinReauth":false}', content_type="application/json"))
        run_vector("I2-RBAC-03", "RBAC_VERTICAL", False, 403, call_create_account_forbidden)
        run_vector("I2-RBAC-04", "RBAC_VERTICAL", False, 403, lambda: http_req(
            f"{api_base}/api/v1/audit-logs/verifications", method="POST", jwt=jwt_hr_creator, body=b""))
        run_vector("I2-RBAC-05", "RBAC_VERTICAL", False, 403, call_create_doc_forbidden)
        run_vector("I2-RBAC-06", "RBAC_VERTICAL", False, 403, lambda: http_req(
            f"{api_base}/api/v1/document-versions/{ver_hr_conf_id}/signatures/prepare", method="POST", jwt=jwt_auditor, body=b"{}", content_type="application/json"))

        # === BLOQUE 2: RBAC HORIZONTAL / IDENTIDAD (4 vectores) ===
        run_vector("I2-HORIZ-01", "RBAC_HORIZONTAL", False, 403, lambda: http_req(
            f"{api_base}/api/v1/document-versions/{ver_hr_conf_id}/signatures/prepare", method="POST", jwt=jwt_signer_b,
            body=json.dumps({"slotId": slot_a_id}).encode("utf-8"), content_type="application/json"))
        run_vector("I2-HORIZ-02", "RBAC_HORIZONTAL", False, 403, lambda: http_req(
            f"{api_base}/api/v1/document-versions/{ver_hr_conf_id}/signature-slots/{slot_a_id}/reject", method="POST", jwt=jwt_signer_b,
            body=b'{"rejectionReason":"Intento horizontal no autorizado"}', content_type="application/json"))
        run_vector("I2-HORIZ-03", "RBAC_HORIZONTAL", False, 403, call_horiz_dni_mismatch)
        run_vector("I2-HORIZ-04", "RBAC_HORIZONTAL", False, 401, lambda: (
            lambda r: (r["status"], r["latency_ms"], r["body_raw"])
        )(authenticate_phase1_2(api_base, pki_port, "luis.paredes", "SecureP@ssw0rd2026!", cert_carlos)))

        # === BLOQUE 3: ABAC CONTEXTUAL (DEPARTAMENTO + SENSIBILIDAD, 5 vectores) ===
        run_vector("I2-ABAC-01", "ABAC_DEPARTMENT", False, 403, lambda: http_req(
            f"{api_base}/api/v1/documents/{doc_hr_int_id}", jwt=jwt_ops_creator))
        run_vector("I2-ABAC-02", "ABAC_DEPARTMENT", False, 403, lambda: http_req(
            f"{api_base}/api/v1/document-versions/{ver_hr_int_id}/viewer-summary", jwt=jwt_ops_creator))
        run_vector("I2-ABAC-03", "ABAC_DEPARTMENT", False, 403, lambda: http_req(
            f"{api_base}/api/v1/documents/{doc_hr_int_id}/versions/{ver_hr_int_id}/content", jwt=jwt_ops_creator))
        run_vector("I2-ABAC-04", "ABAC_SENSITIVITY", False, 403, lambda: http_req(
            f"{api_base}/api/v1/documents/{doc_hr_conf_id}", jwt=jwt_hr_creator))
        run_vector("I2-ABAC-05", "ABAC_SENSITIVITY", False, 403, lambda: http_req(
            f"{api_base}/api/v1/documents/{doc_hr_rest_id}", jwt=jwt_reviewer))

        # === BLOQUE 4: STEP-UP 428 Y REVOCACION DE SESION (3 vectores) ===
        run_vector("I2-STEPUP-01", "STEP_UP_REAUTH", False, 428, lambda: http_req(
            f"{api_base}/api/v1/documents/{doc_hr_rest_id}/versions/{ver_hr_rest_id}/content", jwt=jwt_signer_b))
        run_vector("I2-STEPUP-02", "STEP_UP_REAUTH", True, 200, lambda: http_req(
            f"{api_base}/api/v1/documents/{doc_hr_rest_id}/versions/{ver_hr_rest_id}/content", jwt=jwt_signer_b,
            extra_headers={"X-Step-Up-Pin-Verified": "true"}))
        run_vector("I2-SESS-01", "SESSION_REVOCATION", False, 401, lambda: http_req(
            f"{api_base}/api/v1/documents/{doc_hr_conf_id}", jwt=jwt_revoked_sess))

        # === BLOQUE 5: REVOCACION PKI OCSP/CRL Y POLITICA FAIL-CLOSED (6 vectores) ===
        def run_pki_login_vector(vec_id: str, mode: str, expected: int, is_ctrl: bool) -> None:
            for rep in range(1, args.reps + 1):
                c_fresh = pki_call(pki_port, "/control/issue-cert", {"dni": "99112233", "cn": "ROSA VARGAS", "mode": mode})
                res = authenticate_phase1_2(api_base, pki_port, "lab.signer.b", "LabPassword2026!", c_fresh)
                passed = (res["status"] == expected)
                results_rows.append({
                    "vector_id": vec_id,
                    "rep_idx": rep,
                    "threat_class": "PKI_REVOCATION_FAIL_CLOSED",
                    "is_positive_control": str(is_ctrl).upper(),
                    "expected_http_status": expected,
                    "actual_http_status": res["status"],
                    "enforced_correctly": str(passed).upper(),
                    "latency_ms": f"{res['latency_ms']:.3f}",
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "notes": f"mode={mode}; resp={res['body_raw'].replace(chr(10), ' ')[:140]}",
                })
                if rep == 1:
                    print(f"[EXP-7] {vec_id:<14} (PKI_REVOCATION_FAIL_CLOSED) mode={mode} expected={expected} actual={res['status']} ok={passed} ({res['latency_ms']:.1f} ms)")

        run_pki_login_vector("I2-PKI-01", "GOOD", 200, True)
        run_pki_login_vector("I2-PKI-02", "REVOKED", 401, False)
        run_pki_login_vector("I2-PKI-03", "CRL_ONLY_REVOKED", 401, False)
        run_pki_login_vector("I2-PKI-04", "UNREACHABLE", 401, False)
        run_pki_login_vector("I2-PKI-05", "EXPIRED", 401, False)

        # Re-autenticar signer_b tras run_pki_login_vector (que roto su HardwareTokenSession)
        sess_signer_b_fresh = authenticate_phase1_2(api_base, pki_port, "lab.signer.b", "LabPassword2026!", cert_signer_b)
        jwt_signer_b_fresh = sess_signer_b_fresh["json"]["accessToken"]

        # Adicionalmente: firma PAdES con certificado revocado via CRL/OCSP rechazado con HTTP 401 antes de sellar PDF
        def run_pki_sign_revoked() -> tuple[int, float, str]:
            c_rev = pki_call(pki_port, "/control/issue-cert", {"dni": "99112233", "cn": "ROSA VARGAS", "mode": "REVOKED"})
            doc_s_id, ver_s_id = upload_doc(jwt_signer_a, "EXP-2026-011", "CONFIDENTIAL", "PKI-SIGN")
            cp, _, rp = http_req(
                f"{api_base}/api/v1/document-versions/{ver_s_id}/signatures/prepare",
                method="POST", jwt=jwt_signer_b_fresh, body=b"{}", content_type="application/json",
            )
            if cp != 200:
                return cp, 0.0, rp
            prep = json.loads(rp)
            sig_b64 = pki_call(pki_port, "/control/sign-digest", {"keyId": c_rev["keyId"], "hashHex": prep["preparedDocumentHash"]})["signatureBase64"]
            return http_req(
                f"{api_base}/api/v1/document-versions/{ver_s_id}/signatures",
                method="POST", jwt=jwt_signer_b_fresh,
                body=json.dumps({
                    "slotId": prep["slotId"],
                    "certificateDni": "99112233",
                    "documentHash": prep["preparedDocumentHash"],
                    "signatureValue": sig_b64,
                    "signerSubjectDn": c_rev["subjectDn"],
                    "certificateSerialNumber": c_rev["serialHex"],
                    "clientCertificatePem": c_rev["certificatePem"],
                }).encode("utf-8"),
                content_type="application/json",
            )

        run_vector("I2-PKI-06", "PKI_REVOCATION_FAIL_CLOSED", False, 401, run_pki_sign_revoked)

        # Guardar CSV real
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = [
            "vector_id", "rep_idx", "threat_class", "is_positive_control",
            "expected_http_status", "actual_http_status", "enforced_correctly",
            "latency_ms", "timestamp_utc", "notes",
        ]
        with out_path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            w.writerows(results_rows)

        total = len(results_rows)
        ok_cnt = sum(1 for r in results_rows if r["enforced_correctly"] == "TRUE")
        print(f"\n[EXP-7] COMPLETADO: {ok_cnt}/{total} ejecuciones validas ({len({r['vector_id'] for r in results_rows})} vectores) guardadas en {out_path}")
    finally:
        for p in (chaska_proc, pki_proc):
            if p is not None and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        try:
            run_mysql_admin(args.mysql_bin, db_user, db_pass, f"DROP DATABASE IF EXISTS {LAB_DB_NAME};")
            print(f"[EXP-7] Esquema temporal {LAB_DB_NAME} eliminado limpiamente.")
        except Exception as exc:
            print(f"[EXP-7 WARN] No se pudo limpiar {LAB_DB_NAME}: {exc}", file=sys.stderr)
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
