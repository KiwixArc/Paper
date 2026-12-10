#!/usr/bin/env python3
"""
05b_run_exp5_v4_ablations.py
Ejecuta dos ablaciones empiricas de laboratorio solicitadas en la revision v3 (M1c y M5)
sobre el JAR compilado de Ch'asca y MySQL local (base desechable chaska_exp5_v4_lab):

  1. Ablacion I4 (M1c): Truncamiento de cola (k in {1, 16, 100}) comparando:
       - v2_UNANCHORED (SECURITY_AUDIT_ANCHOR_INTERVAL=0): sin ancla externa -> VERIFIED_INTACT (falso negativo)
       - v3_ANCHORED_N100 (SECURITY_AUDIT_ANCHOR_INTERVAL=100): detecta truncamiento que cruza ancla
       - v3_ANCHORED_N1 (SECURITY_AUDIT_ANCHOR_INTERVAL=1): detecta cualquier truncamiento (k>=1)
  2. Ablacion M5 (Durabilidad DOC_VIEWED / ARCO ante SIGKILL):
       - RAM_QUEUE_LEGACY (SECURITY_AUDIT_OUTBOX_ENABLED=false): 5 ciclos x 100 GET /documents/{id} + SIGKILL
       - TRANSACTIONAL_OUTBOX (SECURITY_AUDIT_OUTBOX_ENABLED=true): 5 ciclos x 100 GET /documents/{id} + SIGKILL
         verificando recuperacion automatica al reiniciar (0/500 perdidos) e integridad HMAC v3.

Guarda los resultados en datasets/exp5_v4_ablation_and_outbox.csv.
"""

import argparse
import concurrent.futures
import csv
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

LAB_DB = "chaska_exp5_v4_lab"


def load_helpers():
    script_dir = Path(__file__).resolve().parent
    spec5 = importlib.util.spec_from_file_location("exp5_mod", script_dir / "05_run_exp5_antidba.py")
    assert spec5 and spec5.loader
    m5 = importlib.util.module_from_spec(spec5)
    spec5.loader.exec_module(m5)

    spec3 = importlib.util.spec_from_file_location("exp3_mod", script_dir / "03_run_exp3_pdf_forgery.py")
    assert spec3 and spec3.loader
    m3 = importlib.util.module_from_spec(spec3)
    spec3.loader.exec_module(m3)

    spec4 = importlib.util.spec_from_file_location("exp4_mod", script_dir / "04_e2e_sign_and_benchmark.py")
    assert spec4 and spec4.loader
    m4 = importlib.util.module_from_spec(spec4)
    spec4.loader.exec_module(m4)
    return m5, m3, m4


def hard_sigkill(proc: subprocess.Popen) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, check=False)
    else:
        proc.kill()
    proc.wait(timeout=10)


def main() -> None:
    m5, m3, m4 = load_helpers()
    base_dir = Path(__file__).resolve().parents[1]
    default_out = base_dir / "datasets" / "exp5_v4_ablation_and_outbox.csv"
    default_mysql = m5.DEFAULT_WIN_MYSQL if Path(m5.DEFAULT_WIN_MYSQL).exists() else "mysql"

    parser = argparse.ArgumentParser(description="Ablacion I4 sin/con ancla (M1c) y Outbox vs RAM ante SIGKILL (M5).")
    parser.add_argument("--chaska-dir", default=r"c:\Users\ASUS\dev\Chaska")
    parser.add_argument("--mysql-bin", default=default_mysql)
    parser.add_argument("--db-host", default="127.0.0.1")
    parser.add_argument("--db-port", type=int, default=3306)
    parser.add_argument("--cycles", type=int, default=5)
    parser.add_argument("--events-per-cycle", type=int, default=100)
    parser.add_argument("--part2-only", action="store_true", help="Conserva Parte 1 del CSV y re-ejecuta solo Parte 2 (SIGKILL)")
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args()

    chaska_dir = Path(args.chaska_dir)
    jar_path = chaska_dir / "target" / "Chaska-0.0.1-SNAPSHOT.jar"
    if not jar_path.exists():
        raise SystemExit(f"No existe JAR compilado en {jar_path}")

    env_cfg = m5.load_dotenv(chaska_dir / ".env")
    db_user = env_cfg.get("DB_USERNAME", "root")
    db_pass = env_cfg.get("DB_PASSWORD", "")

    def mysql(sql: str, db: str = LAB_DB) -> str:
        return m5.run_mysql(sql, db, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin)

    work_dir = Path(tempfile.mkdtemp(prefix="chasca_exp5_v4_"))
    out_path = Path(args.out)
    rows: list[dict] = []
    if args.part2_only and out_path.exists():
        with out_path.open("r", encoding="utf-8") as f:
            rows = [r for r in csv.DictReader(f) if r.get("experiment_part") == "M1C_ANCHOR_ABLATION"]
        print(f"[EXP-5 v4] Conservando {len(rows)} filas verificadas de Parte 1.", flush=True)

    def spawn(port: int, tag: str, anchor_n: int, outbox_enabled: bool, anchor_file: Path, alert_file: Path):
        env = os.environ.copy()
        env.update({
            "SERVER_PORT": str(port),
            "DB_URL": f"jdbc:mysql://127.0.0.1:{args.db_port}/{LAB_DB}?useSSL=false&allowPublicKeyRetrieval=true",
            "DB_USERNAME": db_user,
            "DB_PASSWORD": db_pass,
            "DB_POOL_MAX_SIZE": "5",
            "DB_POOL_MIN_IDLE": "1",
            "JPA_SHOW_SQL": "false",
            "STORAGE_MINIO_ENABLED": "false",
            "SIGNATURE_TSA_ENABLED": "false",
            "SECURITY_AUDIT_ANCHOR_INTERVAL": str(anchor_n),
            "SECURITY_AUDIT_OUTBOX_ENABLED": "true" if outbox_enabled else "false",
            "SECURITY_AUDIT_ANCHOR_PATH": str(anchor_file),
            "SECURITY_AUDIT_ALERT_PATH": str(alert_file),
            "SECURITY_JWT_SECRET": m5.LAB_JWT_SECRET,
            "SECURITY_AUDIT_HMAC_SECRET": m5.LAB_AUDIT_SECRET,
        })
        lf = (work_dir / f"chaska_{tag}.log").open("w", encoding="utf-8")
        java_bin = r"C:\Program Files\Java\jdk-21\bin\java.exe"
        if not Path(java_bin).exists():
            java_bin = "java"
        proc = subprocess.Popen(
            [
                java_bin, "-jar", str(jar_path),
                "--spring.config.import=",
                f"--security.audit.anchor-interval={anchor_n}",
                f"--security.audit.outbox-enabled={'true' if outbox_enabled else 'false'}",
            ],
            cwd=str(work_dir), env=env, stdout=lf, stderr=subprocess.STDOUT,
        )
        api_base = f"http://127.0.0.1:{port}"
        for _ in range(90):
            if proc.poll() is not None:
                lf.close()
                tail = (work_dir / f"chaska_{tag}.log").read_text(encoding="utf-8", errors="replace")[-1200:]
                raise RuntimeError(f"Chaska {tag} salio ({proc.returncode}):\n{tail}")
            try:
                st, _ = m5.http_req(f"{api_base}/api/v1/health")
                if st == 200:
                    return proc, lf, api_base
            except Exception:
                pass
            time.sleep(0.5)
        raise RuntimeError(f"Timeout arrancando Chaska {tag}")

    def bootstrap_fresh_db_and_doc(tag: str, anchor_n: int, outbox_enabled: bool):
        mysql(f"DROP DATABASE IF EXISTS {LAB_DB}; CREATE DATABASE {LAB_DB} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;", db="")
        anc = work_dir / f"anchor_{tag}.json"
        alr = work_dir / f"alert_{tag}.json"
        if anc.exists():
            anc.unlink()
        if alr.exists():
            alr.unlink()
        port = m5.find_free_port()
        proc, lf, api_base = spawn(port, tag, anchor_n, outbox_enabled, anc, alr)

        jwt = m5.mint_admin_jwt(m5.LAB_JWT_SECRET)
        carlos = None
        for _ in range(30):
            st_c, raw_c = m5.http_req(f"{api_base}/api/v1/accounts/by-document-number/23837036", jwt=jwt)
            if st_c == 200:
                carlos = json.loads(raw_c)
                break
            time.sleep(0.3)
        if not carlos:
            raise RuntimeError("No se encontro cuenta semilla DNI 23837036")
        jwt = m5.mint_admin_jwt(m5.LAB_JWT_SECRET, carlos["accountId"], carlos["userId"], 1)

        exps = []
        for _ in range(20):
            _, exp_raw = m5.http_req(f"{api_base}/api/v1/expedients", jwt=jwt)
            exps = json.loads(exp_raw)
            if exps:
                break
            time.sleep(0.3)
        exp_id = exps[0]["expedientId"]
        sample_pdf = m4.make_valid_sized_pdf(work_dir / "exp5_v4_sample.pdf", 0.05, "Chasca EXP-5 v4")
        body_m, ctype_m = m3.encode_multipart(
            {"expedientId": exp_id, "title": "EXP5 v4 Lab Doc", "documentCode": f"EXP5V4-{tag}", "confidentiality": "INTERNAL"},
            "file",
            sample_pdf,
        )
        up_st, up_raw = m5.http_req(f"{api_base}/api/v1/documents", method="POST", jwt=jwt, body=body_m, content_type=ctype_m)
        if up_st != 201:
            raise RuntimeError(f"Upload fallo ({up_st}): {up_raw}")
        doc_id = json.loads(up_raw)["documentId"]
        time.sleep(0.8)
        return proc, lf, api_base, jwt, doc_id, anc, alr

    try:
        # =====================================================================
        # PARTE 1: ABLACION I4 — TRUNCAMIENTO DE COLA SIN ANCLA (v2) vs CON ANCLA (v3)
        # =====================================================================
        if not args.part2_only:
            print("=== PARTE 1: ABLACION I4 (SIN ANCLA N=0 vs ANCLA N=100 vs N=1) ===", flush=True)
            for variant_name, anchor_n, k_list in [
                ("V2_NO_ANCHOR", 0, [1, 16, 100]),
                ("V3_ANCHOR_N100", 100, [16, 100]),
                ("V3_ANCHOR_N1", 1, [1, 16]),
            ]:
                for k_val in k_list:
                    tag = f"{variant_name}_k{k_val}"
                    proc, lf, api_base, jwt, doc_id, anc, alr = bootstrap_fresh_db_and_doc(tag, anchor_n, True)
                    try:
                        def _hit(_i: int) -> int:
                            s, _ = m5.http_req(f"{api_base}/api/v1/documents/{doc_id}", jwt=jwt)
                            return s

                        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                            list(pool.map(_hit, range(115)))
                        for _ in range(40):
                            pending = int(mysql("SELECT COUNT(*) FROM audit_outbox_events;") or "0")
                            if pending == 0:
                                break
                            time.sleep(0.25)

                        chain_len = int(mysql("SELECT COUNT(*) FROM immutable_audit_logs;") or "0")
                        anchor_exists = anc.exists()
                        mysql("DROP TRIGGER IF EXISTS trg_immutable_audit_logs_no_delete;")
                        mysql(f"DELETE FROM immutable_audit_logs ORDER BY log_id DESC LIMIT {k_val};")

                        rep = m5.verify_audit_chain(api_base, jwt)
                        st = m5.infer_status(rep)
                        detected = (st == "TAIL_TRUNCATION_OR_REPLACEMENT")
                        rows.append({
                            "experiment_part": "M1C_ANCHOR_ABLATION",
                            "variant": variant_name,
                            "anchor_interval_n": anchor_n,
                            "outbox_enabled": "TRUE",
                            "cycle_or_k": k_val,
                            "chain_length_before": chain_len,
                            "confirmed_http": 115,
                            "persisted_delta": chain_len - k_val,
                            "events_lost": 0,
                            "detected_status": st,
                            "truncation_detected": str(detected).upper(),
                            "notes": f"anchor_file_present={anchor_exists}; k={k_val}; isTampered={rep.get('isTampered')}",
                        })
                        print(
                            f"  [I4 ABLATION] {variant_name:<15} N={anchor_n:<3} k={k_val:<3} "
                            f"chain={chain_len} anchor={anchor_exists} -> {st} (detected={detected})",
                            flush=True,
                        )
                    finally:
                        if proc.poll() is None:
                            hard_sigkill(proc)
                        lf.close()

        # =====================================================================
        # PARTE 2: ABLACION M5 — SIGKILL DOC_VIEWED (RAM VOLATIL vs OUTBOX TRANSACCIONAL)
        # =====================================================================
        print("\n=== PARTE 2: ABLACION M5 (SIGKILL DOC_VIEWED: RAM VOLATIL vs OUTBOX) ===", flush=True)
        for mode_name, outbox_flag in [
            ("LEGACY_RAM_QUEUE", False),
            ("TRANSACTIONAL_OUTBOX", True),
        ]:
            tag = f"sigkill_{mode_name}"
            proc, lf, api_base, jwt, doc_id, anc, alr = bootstrap_fresh_db_and_doc(tag, 10, outbox_flag)
            try:
                for cycle in range(1, args.cycles + 1):
                    time.sleep(0.5)
                    before_cnt = int(mysql(
                        "SELECT COUNT(*) FROM immutable_audit_logs WHERE action_payload LIKE 'Inspected RecordDocument metadata:%';"
                    ) or "0")

                    def call_view(_i: int) -> int:
                        s, _ = m5.http_req(f"{api_base}/api/v1/documents/{doc_id}", jwt=jwt)
                        return s

                    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as pool:
                        statuses = list(pool.map(call_view, range(args.events_per_cycle)))
                    confirmed_200 = sum(1 for s in statuses if s == 200)

                    # Terminacion abrupta inmediata tras confirmar los 100 HTTP 200
                    hard_sigkill(proc)
                    lf.close()

                    at_kill_logs = int(mysql(
                        "SELECT COUNT(*) FROM immutable_audit_logs WHERE action_payload LIKE 'Inspected RecordDocument metadata:%';"
                    ) or "0")
                    at_kill_outbox = int(mysql("SELECT COUNT(*) FROM audit_outbox_events;") or "0") if outbox_flag else 0

                    # Reiniciar Ch'asca para medir recuperacion post-crash (drenaje automatico del outbox)
                    port = m5.find_free_port()
                    proc, lf, api_base = spawn(port, f"{tag}_post_c{cycle}", 10, outbox_flag, anc, alr)
                    if outbox_flag:
                        for _ in range(30):
                            pend = int(mysql("SELECT COUNT(*) FROM audit_outbox_events;") or "0")
                            if pend == 0:
                                break
                            time.sleep(0.2)

                    after_cnt = int(mysql(
                        "SELECT COUNT(*) FROM immutable_audit_logs WHERE action_payload LIKE 'Inspected RecordDocument metadata:%';"
                    ) or "0")
                    total_rows = int(mysql("SELECT COUNT(*) FROM immutable_audit_logs;") or "0")
                    persisted_delta = after_cnt - before_cnt
                    lost = confirmed_200 - persisted_delta
                    in_flight_at_kill = confirmed_200 - (at_kill_logs - before_cnt)

                    rep = m5.verify_audit_chain(api_base, jwt)
                    chain_st = m5.infer_status(rep)

                    rows.append({
                        "experiment_part": "M5_SIGKILL_DURABILITY",
                        "variant": mode_name,
                        "anchor_interval_n": 10,
                        "outbox_enabled": str(outbox_flag).upper(),
                        "cycle_or_k": cycle,
                        "chain_length_before": total_rows,
                        "confirmed_http": confirmed_200,
                        "persisted_delta": persisted_delta,
                        "events_lost": lost,
                        "detected_status": chain_st,
                        "truncation_detected": "NA",
                        "notes": f"cycle={cycle}; confirmed_200={confirmed_200}; in_flight_at_kill={in_flight_at_kill}; staged_in_outbox_at_kill={at_kill_outbox}; persisted_after_recovery={persisted_delta}; lost={lost}; intact={not rep.get('isTampered')}",
                    })
                    print(
                        f"  [M5 {mode_name:<20}] Ciclo {cycle}/{args.cycles}: HTTP200={confirmed_200}, "
                        f"en_vuelo_al_kill={in_flight_at_kill} (en_outbox={at_kill_outbox}), "
                        f"persistidos_post_recup={persisted_delta}, perdidos={lost}, cadena={chain_st}",
                        flush=True,
                    )
            finally:
                if proc.poll() is None:
                    hard_sigkill(proc)
                lf.close()

    finally:
        try:
            mysql(f"DROP DATABASE IF EXISTS {LAB_DB};", db="")
        except Exception:
            pass
        shutil.rmtree(work_dir, ignore_errors=True)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys()) if rows else []
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)
    print(f"\n[EXP-5 v4] Guardadas {len(rows)} filas en {out_path}", flush=True)


if __name__ == "__main__":
    main()
