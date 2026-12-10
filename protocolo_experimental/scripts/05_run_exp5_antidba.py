#!/usr/bin/env python3
"""
05_run_exp5_antidba.py
Ejecuta vectores reales anti-A_DBA sobre una base de datos MySQL DE LABORATORIO
(UPDATE directo, DELETE fila intermedia, DROP TRIGGER + UPDATE, truncamiento de las
ultimas k filas, S3 WORM COMPLIANCE y suite KILL9_LAB_SUITE separando eventos criticos
sincronos vs cola asincrona en RAM bajo SIGKILL/TerminateProcess + verificacion de alerta
forense fuera de banda sin contaminar la cadena HMAC).

ADVERTENCIA DE SEGURIDAD: Requiere --confirm-lab-db y modifica filas en el esquema indicado.
Ejecutar SOLO sobre entorno de laboratorio clonado/desechable.
"""

import argparse
import base64
import concurrent.futures
import csv
import hashlib
import hmac
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

DEFAULT_WIN_MYSQL = r"C:\Program Files\MySQL\MySQL Server 9.4\bin\mysql.exe"
LAB_EXP5_DB = "chaska_exp5_lab"
LAB_JWT_SECRET = "chaska-exp5-lab-jwt-secret-key-at-least-256-bits-long-2026-verified"
LAB_AUDIT_SECRET = "chaska-exp5-lab-audit-hmac-secret-key-2026!"


def run_mysql(
    sql: str,
    db_name: str,
    mysql_user: str,
    mysql_pass: str,
    docker_container: str,
    host: str,
    port: int,
    mysql_bin: str,
) -> str:
    env = os.environ.copy()
    if mysql_pass:
        env["MYSQL_PWD"] = mysql_pass
    if docker_container:
        cmd = ["docker", "exec", "-i", "-e", f"MYSQL_PWD={mysql_pass}", docker_container, "mysql", f"-u{mysql_user}", "-N", "-B", db_name, "-e", sql]
    else:
        db_args = [db_name] if db_name else []
        cmd = [mysql_bin, f"-h{host}", f"-P{port}", f"-u{mysql_user}", "-N", "-B", *db_args, "-e", sql]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False, env=env)
    if res.returncode != 0:
        raise RuntimeError(f"MySQL error ({res.returncode}): {res.stderr.strip()}")
    return res.stdout.strip()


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


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def mint_admin_jwt(secret: str, account_id: str | None = None, user_id: str | None = None, dept_id: int = 1) -> str:
    now = int(time.time())
    header = {"alg": "HS256"}
    payload = {
        "sub": account_id or str(uuid.uuid4()),
        "userId": user_id or str(uuid.uuid4()),
        "username": "carlos.mendoza",
        "documentNumber": "23837036",
        "departmentId": dept_id,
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
    si = f"{b64u(json.dumps(header, separators=(',', ':')).encode())}.{b64u(json.dumps(payload, separators=(',', ':')).encode())}"
    sig = hmac.new(secret.encode("utf-8"), si.encode("ascii"), hashlib.sha256).digest()
    return f"{si}.{b64u(sig)}"


def http_req(url: str, method: str = "GET", jwt: str | None = None, body: bytes | None = None, content_type: str | None = None) -> tuple[int, str]:
    headers = {"Accept": "application/json"}
    if jwt:
        headers["Authorization"] = f"Bearer {jwt}"
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def sigkill_process(proc: subprocess.Popen) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/PID", str(proc.pid)], capture_output=True, check=False)
    else:
        proc.kill()
    proc.wait(timeout=10)


def run_worm_delete_attempt(
    container: str,
    minio_user: str,
    minio_pass: str,
    bucket: str,
    obj_key: str,
) -> tuple[bool, str, str]:
    target = f"local/{bucket}/{obj_key.lstrip('/')}"
    alias_cmd = f"mc alias set local http://127.0.0.1:9000 '{minio_user}' '{minio_pass}' >/dev/null 2>&1"
    ls_res = subprocess.run(
        ["docker", "exec", container, "sh", "-c", f"{alias_cmd} && mc ls --versions --json '{target}'"],
        capture_output=True, text=True, check=False,
    )
    vid = ""
    for line in (ls_res.stdout or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        if not item.get("isDeleteMarker") and item.get("versionId"):
            vid = item["versionId"]
            break
    if not vid:
        raise RuntimeError(f"No se encontro version PUT para {target}: {ls_res.stdout} {ls_res.stderr}")

    r1 = subprocess.run(
        ["docker", "exec", container, "sh", "-c", f"{alias_cmd} && mc rm --vid '{vid}' --force '{target}'"],
        capture_output=True, text=True, check=False,
    )
    r2 = subprocess.run(
        ["docker", "exec", container, "sh", "-c", f"{alias_cmd} && mc rm --vid '{vid}' --force --bypass '{target}'"],
        capture_output=True, text=True, check=False,
    )
    r_ret = subprocess.run(
        ["docker", "exec", container, "sh", "-c", f"{alias_cmd} && mc retention info --vid '{vid}' '{target}'"],
        capture_output=True, text=True, check=False,
    )
    r_chk = subprocess.run(
        ["docker", "exec", container, "sh", "-c", f"{alias_cmd} && mc ls --versions --json '{target}'"],
        capture_output=True, text=True, check=False,
    )

    combined = "\n".join([r1.stdout, r1.stderr, r2.stdout, r2.stderr])
    still_present = vid in (r_chk.stdout or "")
    worm_err = ("WORM protected" in combined) or ("cannot be overwritten" in combined) or ("Access Denied" in combined)
    blocked = (r1.returncode != 0) and (r2.returncode != 0) and still_present and worm_err
    status = "WORM_DELETE_BLOCKED_COMPLIANCE" if blocked else "UNEXPECTED_WORM_DELETE_ALLOWED"
    ret_summary = "; ".join(l.strip() for l in (r_ret.stdout or "").splitlines() if l.strip())
    err_summary = (r2.stderr or r2.stdout or r1.stderr or "").strip()
    notes = f"vid={vid}; rc1={r1.returncode}; rc2={r2.returncode}; {ret_summary}; {err_summary}"[:240]
    return blocked, status, notes


def verify_audit_chain(api_base: str, jwt: str) -> dict:
    req = urllib.request.Request(
        f"{api_base.rstrip('/')}/api/v1/audit-logs/verifications",
        data=b"",
        headers={"Authorization": f"Bearer {jwt}", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def infer_status(report: dict) -> str:
    if not report.get("isTampered"):
        return "VERIFIED_INTACT"
    details = " ".join(report.get("diagnosticDetails", []) or [])
    if "TAIL_TRUNCATION" in details or "WORM anchor" in details or "anchored count" in details:
        return "TAIL_TRUNCATION_OR_REPLACEMENT"
    return "CORRUPTED_ROW"


def append_exp5_rows(out_path: Path, rows: list[dict]) -> None:
    fieldnames = [
        "run_id", "test_category", "attack_type", "anchor_interval_n",
        "chain_length", "truncated_k", "db_user_privilege", "detected_status",
        "detected_log_id", "events_lost_after_kill9", "s3_worm_delete_blocked", "notes",
    ]
    write_header = not out_path.exists() or out_path.stat().st_size == 0
    with out_path.open("a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if write_header:
            writer.writeheader()
        writer.writerows(rows)


def run_kill9_lab_suite(args, out_path: Path) -> None:
    backup_path = out_path.with_name("exp5_antidba_worm_durability_pre_kill9_backup.csv")
    if out_path.exists() and not backup_path.exists():
        shutil.copy2(out_path, backup_path)
        print(f"[EXP-5] Respaldo creado en {backup_path}")

    chaska_dir = Path(args.chaska_dir)
    jar_path = chaska_dir / "target" / "Chaska-0.0.1-SNAPSHOT.jar"
    if not jar_path.exists():
        raise SystemExit(f"No existe JAR en {jar_path}")

    env_cfg = load_dotenv(chaska_dir / ".env")
    db_user = env_cfg.get("DB_USERNAME", args.db_user)
    db_pass = env_cfg.get("DB_PASSWORD", args.db_pass)

    script_dir = Path(__file__).resolve().parent
    spec3 = importlib.util.spec_from_file_location("exp3_mod", script_dir / "03_run_exp3_pdf_forgery.py")
    assert spec3 and spec3.loader
    m3 = importlib.util.module_from_spec(spec3)
    spec3.loader.exec_module(m3)
    spec4 = importlib.util.spec_from_file_location("exp4_mod", script_dir / "04_e2e_sign_and_benchmark.py")
    assert spec4 and spec4.loader
    m4 = importlib.util.module_from_spec(spec4)
    spec4.loader.exec_module(m4)

    work_dir = Path(tempfile.mkdtemp(prefix="chasca_exp5_"))
    jwt = mint_admin_jwt(LAB_JWT_SECRET)
    collected_rows: list[dict] = []

    def spawn_chaska(port: int, cycle_tag: str) -> tuple[subprocess.Popen, object]:
        chaska_env = os.environ.copy()
        chaska_env.update({
            "SERVER_PORT": str(port),
            "DB_URL": f"jdbc:mysql://127.0.0.1:3306/{LAB_EXP5_DB}?useSSL=false&allowPublicKeyRetrieval=true",
            "DB_USERNAME": db_user,
            "DB_PASSWORD": db_pass,
            "JPA_SHOW_SQL": "false",
            "STORAGE_MINIO_ENABLED": "false",
            "SIGNATURE_TSA_ENABLED": "false",
            "SECURITY_AUDIT_ANCHOR_INTERVAL": "10",
            "SECURITY_AUDIT_ANCHOR_PATH": str(work_dir / "anchor.json"),
            "SECURITY_AUDIT_ALERT_PATH": str(work_dir / "alert.json"),
            "SECURITY_JWT_SECRET": LAB_JWT_SECRET,
            "SECURITY_AUDIT_HMAC_SECRET": LAB_AUDIT_SECRET,
        })
        lf = (work_dir / f"chaska_{cycle_tag}.log").open("w", encoding="utf-8")
        proc = subprocess.Popen(
            ["java", "-jar", str(jar_path), "--spring.config.import="],
            cwd=str(work_dir), env=chaska_env, stdout=lf, stderr=subprocess.STDOUT,
        )
        api_base = f"http://127.0.0.1:{port}"
        for _ in range(90):
            if proc.poll() is not None:
                raise RuntimeError(f"Chaska {cycle_tag} termino ({proc.returncode})")
            try:
                st, _ = http_req(f"{api_base}/api/v1/health")
                if st == 200:
                    return proc, lf
            except Exception:
                pass
            time.sleep(0.5)
        raise RuntimeError(f"Timeout arrancando Chaska ({cycle_tag})")

    proc = None
    lf = None
    try:
        run_mysql(
            f"DROP DATABASE IF EXISTS {LAB_EXP5_DB}; CREATE DATABASE {LAB_EXP5_DB} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;",
            "", db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
        )
        port = find_free_port()
        api_base = f"http://127.0.0.1:{port}"
        proc, lf = spawn_chaska(port, "init")

        # Esperar a que IamTestUserSeeder y DocumentManagementSeeder terminen via REST GET /accounts/by-document-number/23837036
        carlos_info = None
        for _ in range(30):
            st_c, raw_c = http_req(f"{api_base}/api/v1/accounts/by-document-number/23837036", jwt=jwt)
            if st_c == 200:
                carlos_info = json.loads(raw_c)
                break
            time.sleep(0.3)
        if not carlos_info:
            raise RuntimeError("No se encontro cuenta sembrada DNI 23837036 en chaska_exp5_lab")
        jwt = mint_admin_jwt(LAB_JWT_SECRET, carlos_info["accountId"], carlos_info["userId"], 1)

        # Subir 1 documento semilla para tener ID valido en DOC_VIEWED asincrono
        exps = []
        for _ in range(20):
            _, exp_raw = http_req(f"{api_base}/api/v1/expedients", jwt=jwt)
            exps = json.loads(exp_raw)
            if exps:
                break
            time.sleep(0.3)
        if not exps:
            raise RuntimeError(f"Lista de expedientes vacia en {LAB_EXP5_DB}")
        exp_id = exps[0]["expedientId"]
        sample_pdf = m4.make_valid_sized_pdf(work_dir / "exp5_sample.pdf", 0.05, "Chasca EXP-5")
        body_m, ctype_m = m3.encode_multipart(
            {"expedientId": exp_id, "title": "EXP5 Lab Doc", "documentCode": "EXP5-LAB-001", "confidentiality": "INTERNAL"},
            "file",
            sample_pdf,
        )
        up_st, up_raw = http_req(f"{api_base}/api/v1/documents", method="POST", jwt=jwt, body=body_m, content_type=ctype_m)
        if up_st != 201:
            raise RuntimeError(f"Upload EXP5 fallo ({up_st}): {up_raw}")
        doc_id = json.loads(up_raw)["documentId"]
        time.sleep(1.0)

        # === BLOQUE 5B: KILL9_SYNC_CRITICAL (5 ciclos x 20 eventos criticos sincronos = 100) ===
        for cycle in range(1, args.kill9_cycles + 1):
            before_sync = int(run_mysql(
                "SELECT COUNT(*) FROM immutable_audit_logs WHERE action_payload LIKE 'Phase 2 Failed:%';",
                LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
            ) or "0")
            confirmed = 0
            for i in range(args.sync_events_per_cycle):
                st, _ = http_req(
                    f"{api_base}/api/v1/authentication/sign-in",
                    method="POST",
                    body=json.dumps({
                        "nonce": f"missing-nonce-{cycle}-{i}-{uuid.uuid4().hex}",
                        "signedNonce": "AAAA",
                        "clientCertificatePem": "INVALID",
                        "wsConnectionId": "ws-exp5-sync",
                    }).encode("utf-8"),
                    content_type="application/json",
                )
                if st == 401:
                    confirmed += 1

            sigkill_process(proc)
            lf.close()

            after_sync = int(run_mysql(
                "SELECT COUNT(*) FROM immutable_audit_logs WHERE action_payload LIKE 'Phase 2 Failed:%';",
                LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
            ) or "0")
            total_rows_sync = int(run_mysql(
                "SELECT COUNT(*) FROM immutable_audit_logs;",
                LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
            ) or "0")
            persisted_delta = after_sync - before_sync
            lost_sync = confirmed - persisted_delta

            port = find_free_port()
            api_base = f"http://127.0.0.1:{port}"
            proc, lf = spawn_chaska(port, f"post_sync_{cycle}")
            rep = verify_audit_chain(api_base, jwt)
            chain_st = infer_status(rep)

            collected_rows.append({
                "run_id": f"EXP5-SYNC-K9-C{cycle}-{int(time.time())}",
                "test_category": "KILL9_DURABILITY",
                "attack_type": "KILL9_SYNC_CRITICAL",
                "anchor_interval_n": 10,
                "chain_length": total_rows_sync,
                "truncated_k": 0,
                "db_user_privilege": "SYSTEM_SIGKILL",
                "detected_status": chain_st,
                "detected_log_id": "NA",
                "events_lost_after_kill9": lost_sync,
                "s3_worm_delete_blocked": "NA",
                "notes": f"cycle={cycle}; confirmed_http_401={confirmed}; persisted={persisted_delta}; lost={lost_sync}; v3_intact={not rep.get('isTampered')}",
            })
            print(f"[EXP-5B SYNC] Ciclo {cycle}: confirmados={confirmed}, persistidos={persisted_delta}, perdidos={lost_sync}, cadena={chain_st}")

        # === BLOQUE 5C: KILL9_ASYNC_QUEUE (5 ciclos x 100 peticiones concurrentes asincronas = 500) ===
        for cycle in range(1, args.kill9_cycles + 1):
            time.sleep(1.0)
            before_async = int(run_mysql(
                "SELECT COUNT(*) FROM immutable_audit_logs WHERE action_payload LIKE 'Inspected RecordDocument metadata:%';",
                LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
            ) or "0")

            def call_doc_view(_i: int) -> int:
                s, _ = http_req(f"{api_base}/api/v1/documents/{doc_id}", jwt=jwt)
                return s

            with concurrent.futures.ThreadPoolExecutor(max_workers=25) as pool:
                statuses = list(pool.map(call_doc_view, range(args.async_events_per_cycle)))
            confirmed_200 = sum(1 for s in statuses if s == 200)

            sigkill_process(proc)
            lf.close()

            after_async = int(run_mysql(
                "SELECT COUNT(*) FROM immutable_audit_logs WHERE action_payload LIKE 'Inspected RecordDocument metadata:%';",
                LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
            ) or "0")
            total_rows_async = int(run_mysql(
                "SELECT COUNT(*) FROM immutable_audit_logs;",
                LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
            ) or "0")
            persisted_delta = after_async - before_async
            lost_async = confirmed_200 - persisted_delta

            port = find_free_port()
            api_base = f"http://127.0.0.1:{port}"
            proc, lf = spawn_chaska(port, f"post_async_{cycle}")
            rep = verify_audit_chain(api_base, jwt)
            chain_st = infer_status(rep)

            collected_rows.append({
                "run_id": f"EXP5-ASYNC-K9-C{cycle}-{int(time.time())}",
                "test_category": "KILL9_DURABILITY",
                "attack_type": "KILL9_ASYNC_QUEUE",
                "anchor_interval_n": 10,
                "chain_length": total_rows_async,
                "truncated_k": 0,
                "db_user_privilege": "SYSTEM_SIGKILL",
                "detected_status": chain_st,
                "detected_log_id": "NA",
                "events_lost_after_kill9": lost_async,
                "s3_worm_delete_blocked": "NA",
                "notes": f"cycle={cycle}; confirmed_http_200={confirmed_200}; persisted={persisted_delta}; lost={lost_async}; chain_intact_post_crash={not rep.get('isTampered')}",
            })
            print(f"[EXP-5C ASYNC] Ciclo {cycle}: HTTP200={confirmed_200}, persistidos={persisted_delta}, perdidos={lost_async}, cadena={chain_st}")

        # === BLOQUE 5A: OOB_TAMPER_NO_CONTAMINATION (alerta forense fuera de banda) ===
        count_before_tamper = int(run_mysql(
            "SELECT COUNT(*) FROM immutable_audit_logs;",
            LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
        ) or "0")
        mid_id = run_mysql(
            f"SELECT log_id FROM immutable_audit_logs ORDER BY log_id ASC LIMIT 1 OFFSET {count_before_tamper // 2};",
            LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
        )
        run_mysql(
            "DROP TRIGGER IF EXISTS trg_immutable_audit_logs_no_update;",
            LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
        )
        run_mysql(
            f"UPDATE immutable_audit_logs SET action_payload='{{\"tampered\":true}}' WHERE log_id={mid_id};",
            LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
        )
        tamper_rep = verify_audit_chain(api_base, jwt)
        tamper_st = infer_status(tamper_rep)
        count_after_tamper = int(run_mysql(
            "SELECT COUNT(*) FROM immutable_audit_logs;",
            LAB_EXP5_DB, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin,
        ) or "0")
        alert_path = work_dir / "alert.json"
        alert_ok = alert_path.exists() and (tamper_st in alert_path.read_text(encoding="utf-8", errors="replace"))
        zero_contamination = (count_before_tamper == count_after_tamper) and alert_ok
        comp_ids = tamper_rep.get("compromisedLogIds") or []
        collected_rows.append({
            "run_id": f"EXP5-OOB-ALERT-{int(time.time())}",
            "test_category": "OOB_FORENSIC_ALERT",
            "attack_type": "OOB_TAMPER_NO_CONTAMINATION",
            "anchor_interval_n": 10,
            "chain_length": count_before_tamper,
            "truncated_k": 0,
            "db_user_privilege": f"DBA_{db_user}",
            "detected_status": tamper_st,
            "detected_log_id": str(comp_ids[0]) if comp_ids else str(mid_id),
            "events_lost_after_kill9": 0,
            "s3_worm_delete_blocked": "NA",
            "notes": f"rows_before={count_before_tamper}; rows_after_verify={count_after_tamper}; zero_chain_mutation={count_before_tamper == count_after_tamper}; oob_alert_written={alert_ok}",
        })
        print(f"[EXP-5A OOB] status={tamper_st} id={comp_ids[0] if comp_ids else mid_id} zero_contamination={zero_contamination}")

        append_exp5_rows(out_path, collected_rows)
        print(f"[EXP-5] Suite KILL9_LAB_SUITE agregada ({len(collected_rows)} filas) en {out_path}")
    finally:
        if proc is not None and proc.poll() is None:
            sigkill_process(proc)
        if lf is not None:
            try:
                lf.close()
            except Exception:
                pass
        try:
            run_mysql(f"DROP DATABASE IF EXISTS {LAB_EXP5_DB};", "", db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin)
        except Exception:
            pass
        shutil.rmtree(work_dir, ignore_errors=True)


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    default_out = base_dir / "datasets" / "exp5_antidba_worm_durability.csv"
    default_mysql = DEFAULT_WIN_MYSQL if Path(DEFAULT_WIN_MYSQL).exists() else "mysql"

    parser = argparse.ArgumentParser(description="Pruebas anti-DBA, truncamiento de cola, S3 WORM y kill -9 (EXP-5).")
    parser.add_argument("--confirm-lab-db", action="store_true", help="Confirmacion obligatoria de entorno de laboratorio")
    parser.add_argument("--api-base", default="http://localhost:8080")
    parser.add_argument("--jwt", default="", help="JWT con permiso audit:verify (ADMIN/AUDITOR)")
    parser.add_argument("--anchor-interval-n", type=int, default=100, choices=[1, 10, 100, 1000])
    parser.add_argument("--docker-container", default="", help="Ej. chaska-mysql (vacio = mysql CLI local)")
    parser.add_argument("--mysql-bin", default=default_mysql)
    parser.add_argument("--db-host", default="127.0.0.1")
    parser.add_argument("--db-port", type=int, default=3306)
    parser.add_argument("--db-name", default="chaskaDB")
    parser.add_argument("--db-user", default="root")
    parser.add_argument("--db-pass", default="")
    parser.add_argument("--minio-container", default="chasca-minio-worm")
    parser.add_argument("--minio-user", default="")
    parser.add_argument("--minio-pass", default="")
    parser.add_argument("--minio-bucket", default="chasca-document-bucket")
    parser.add_argument("--anchor-object", default="audit-anchors/anchor-300.json")
    parser.add_argument("--chaska-dir", default=r"c:\Users\ASUS\dev\Chaska")
    parser.add_argument("--kill9-cycles", type=int, default=5)
    parser.add_argument("--sync-events-per-cycle", type=int, default=20)
    parser.add_argument("--async-events-per-cycle", type=int, default=100)
    parser.add_argument("--attack", required=True, choices=[
        "TRIGGER_BLOCK_UPDATE",
        "TRIGGER_BLOCK_DELETE",
        "DROP_TRIGGER_UPDATE_PAYLOAD",
        "DROP_TRIGGER_DELETE_MIDDLE",
        "TRUNCATE_TAIL",
        "WORM_DELETE_ATTEMPT",
        "KILL9_LAB_SUITE",
    ])
    parser.add_argument("--truncate-k", type=int, default=1, help="Solo para TRUNCATE_TAIL (ej. 1, 5, N-1, N, 2N)")
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args()

    if not args.confirm_lab_db:
        raise SystemExit("Abortado: pasa --confirm-lab-db tras confirmar que operas sobre un entorno de laboratorio.")

    out_path = Path(args.out)
    if args.attack == "KILL9_LAB_SUITE":
        run_kill9_lab_suite(args, out_path)
        return

    run_id = f"EXP5-{int(time.time())}"
    truncated_k = 0
    s3_worm_blocked = "NA"

    if args.attack == "WORM_DELETE_ATTEMPT":
        if not args.minio_user or not args.minio_pass:
            raise SystemExit("Para WORM_DELETE_ATTEMPT se requieren --minio-user y --minio-pass.")
        blocked, status, notes = run_worm_delete_attempt(
            args.minio_container, args.minio_user, args.minio_pass, args.minio_bucket, args.anchor_object
        )
        test_cat = "WORM_OBJECT_LOCK"
        attack_label = "S3_WORM_DELETE_BYPASS"
        chain_len = 0
        priv = "MINIO_ROOT"
        det_id = args.anchor_object
        s3_worm_blocked = "TRUE" if blocked else "FALSE"
    else:
        if not args.jwt or not args.db_pass:
            raise SystemExit("Para ataques SQL se requieren --jwt y --db-pass.")
        test_cat = "SQL_TAMPERING"
        attack_label = args.attack
        priv = f"DBA_{args.db_user}"
        count_str = run_mysql("SELECT COUNT(*) FROM immutable_audit_logs;", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
        chain_len = int(count_str or "0")
        if chain_len < 3:
            raise SystemExit(f"La tabla immutable_audit_logs solo tiene {chain_len} filas; genera actividad previa.")

        if args.attack == "TRIGGER_BLOCK_UPDATE":
            try:
                run_mysql("UPDATE immutable_audit_logs SET action_payload='TAMPERED' LIMIT 1;", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
                status = "UNEXPECTED_UPDATE_ALLOWED"
            except RuntimeError as e:
                status = f"TRIGGER_BLOCKED ({str(e)[:80]})"
            report = verify_audit_chain(args.api_base, args.jwt)
        elif args.attack == "TRIGGER_BLOCK_DELETE":
            try:
                run_mysql("DELETE FROM immutable_audit_logs LIMIT 1;", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
                status = "UNEXPECTED_DELETE_ALLOWED"
            except RuntimeError as e:
                status = f"TRIGGER_BLOCKED ({str(e)[:80]})"
            report = verify_audit_chain(args.api_base, args.jwt)
        elif args.attack == "DROP_TRIGGER_UPDATE_PAYLOAD":
            run_mysql("DROP TRIGGER IF EXISTS trg_immutable_audit_logs_no_update;", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
            mid_id = run_mysql(f"SELECT log_id FROM immutable_audit_logs ORDER BY log_id ASC LIMIT 1 OFFSET {chain_len // 2};", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
            run_mysql(f"UPDATE immutable_audit_logs SET action_payload='{{\"tampered\":true}}' WHERE log_id={mid_id};", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
            report = verify_audit_chain(args.api_base, args.jwt)
            status = infer_status(report)
        elif args.attack == "DROP_TRIGGER_DELETE_MIDDLE":
            run_mysql("DROP TRIGGER IF EXISTS trg_immutable_audit_logs_no_delete;", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
            mid_id = run_mysql(f"SELECT log_id FROM immutable_audit_logs ORDER BY log_id ASC LIMIT 1 OFFSET {chain_len // 2};", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
            run_mysql(f"DELETE FROM immutable_audit_logs WHERE log_id={mid_id};", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
            report = verify_audit_chain(args.api_base, args.jwt)
            status = infer_status(report)
        else:  # TRUNCATE_TAIL
            truncated_k = args.truncate_k
            run_mysql("DROP TRIGGER IF EXISTS trg_immutable_audit_logs_no_delete;", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
            run_mysql(f"DELETE FROM immutable_audit_logs ORDER BY log_id DESC LIMIT {truncated_k};", args.db_name, args.db_user, args.db_pass, args.docker_container, args.db_host, args.db_port, args.mysql_bin)
            report = verify_audit_chain(args.api_base, args.jwt)
            status = infer_status(report)

        comp_ids = report.get("compromisedLogIds", []) or []
        det_id = str(comp_ids[0]) if comp_ids else "NA"
        notes = "; ".join(report.get("diagnosticDetails", []) or [])[:180]

    append_exp5_rows(out_path, [{
        "run_id": run_id,
        "test_category": test_cat,
        "attack_type": attack_label,
        "anchor_interval_n": args.anchor_interval_n,
        "chain_length": chain_len,
        "truncated_k": truncated_k,
        "db_user_privilege": priv,
        "detected_status": status,
        "detected_log_id": det_id,
        "events_lost_after_kill9": "NA",
        "s3_worm_delete_blocked": s3_worm_blocked,
        "notes": notes,
    }])
    print(f"[EXP-5] {attack_label} (N={args.anchor_interval_n}, k={truncated_k}) -> {status} (id={det_id})")


if __name__ == "__main__":
    main()
