#!/usr/bin/env python3
"""
03d_run_chasca_on_external55.py
Evalua en vivo el analizador forense de Ch'asca (POST /api/v1/documents + GET /viewer-summary)
sobre los 55 PDFs del corpus publico externo (corpus_exp3_external: 32 ataques publicados por
Ruhr-Universitat Bochum CCS'19/NDSS'21/S&P'21 + 23 benignos firmados de terceros IOFE/RUB)
usando una base MySQL desechable (chaska_exp3_ext_lab) y fusiona los resultados reales en
datasets/exp3_external_corpus_matrix.csv.
"""

import argparse
import csv
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.error
import uuid
from pathlib import Path

LAB_DB = "chaska_exp3_ext_lab"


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

    spec3c = importlib.util.spec_from_file_location("exp3c_mod", script_dir / "03c_run_exp3_full_and_external_baselines.py")
    assert spec3c and spec3c.loader
    m3c = importlib.util.module_from_spec(spec3c)
    spec3c.loader.exec_module(m3c)
    return m5, m3, m3c


def main() -> None:
    m5, m3, m3c = load_helpers()
    base_dir = Path(__file__).resolve().parents[1]
    ext_dir = base_dir / "datasets" / "corpus_exp3_external"
    matrix_csv = base_dir / "datasets" / "exp3_external_corpus_matrix.csv"
    default_mysql = m5.DEFAULT_WIN_MYSQL if Path(m5.DEFAULT_WIN_MYSQL).exists() else "mysql"

    parser = argparse.ArgumentParser(description="Evalua Ch'asca en vivo sobre los 55 PDFs del corpus externo (M2).")
    parser.add_argument("--chaska-dir", default=r"c:\Users\ASUS\dev\Chaska")
    parser.add_argument("--mysql-bin", default=default_mysql)
    parser.add_argument("--db-host", default="127.0.0.1")
    parser.add_argument("--db-port", type=int, default=3306)
    args = parser.parse_args()

    chaska_dir = Path(args.chaska_dir)
    jar_path = chaska_dir / "target" / "Chaska-0.0.1-SNAPSHOT.jar"
    if not jar_path.exists():
        raise SystemExit(f"No existe JAR en {jar_path}")

    env_cfg = m5.load_dotenv(chaska_dir / ".env")
    db_user = env_cfg.get("DB_USERNAME", "root")
    db_pass = env_cfg.get("DB_PASSWORD", "")

    def mysql(sql: str, db: str = LAB_DB) -> str:
        return m5.run_mysql(sql, db, db_user, db_pass, "", args.db_host, args.db_port, args.mysql_bin)

    manifest = json.loads((ext_dir / "manifest_external.json").read_text(encoding="utf-8"))
    work_dir = Path(tempfile.mkdtemp(prefix="chasca_exp3_ext_"))
    proc = None
    lf = None
    chasca_results: dict[str, dict[str, str]] = {}

    try:
        mysql(f"DROP DATABASE IF EXISTS {LAB_DB}; CREATE DATABASE {LAB_DB} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;", db="")
        port = m5.find_free_port()
        api_base = f"http://127.0.0.1:{port}"
        env = os.environ.copy()
        env.update({
            "SERVER_PORT": str(port),
            "DB_URL": f"jdbc:mysql://127.0.0.1:{args.db_port}/{LAB_DB}?useSSL=false&allowPublicKeyRetrieval=true",
            "DB_USERNAME": db_user,
            "DB_PASSWORD": db_pass,
            "JPA_SHOW_SQL": "false",
            "STORAGE_MINIO_ENABLED": "false",
            "SIGNATURE_TSA_ENABLED": "false",
            "SECURITY_AUDIT_ANCHOR_INTERVAL": "0",
            "SECURITY_AUDIT_OUTBOX_ENABLED": "false",
            "SECURITY_JWT_SECRET": m5.LAB_JWT_SECRET,
            "SECURITY_AUDIT_HMAC_SECRET": m5.LAB_AUDIT_SECRET,
        })
        lf = (work_dir / "chaska_exp3_ext.log").open("w", encoding="utf-8")
        proc = subprocess.Popen(
            ["java", "-jar", str(jar_path), "--spring.config.import="],
            cwd=str(work_dir), env=env, stdout=lf, stderr=subprocess.STDOUT,
        )
        for _ in range(90):
            if proc.poll() is not None:
                raise RuntimeError(f"Chaska salio ({proc.returncode})")
            try:
                st, _ = m5.http_req(f"{api_base}/api/v1/health")
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.5)
        else:
            raise RuntimeError("Timeout arrancando Chaska para EXP-3 externo")

        jwt = m5.mint_admin_jwt(m5.LAB_JWT_SECRET)
        carlos = None
        for _ in range(30):
            st_c, raw_c = m5.http_req(f"{api_base}/api/v1/accounts/by-document-number/23837036", jwt=jwt)
            if st_c == 200:
                carlos = json.loads(raw_c)
                break
            time.sleep(0.3)
        jwt = m5.mint_admin_jwt(m5.LAB_JWT_SECRET, carlos["accountId"], carlos["userId"], 1)

        exps = []
        for _ in range(20):
            _, exp_raw = m5.http_req(f"{api_base}/api/v1/expedients", jwt=jwt)
            exps = json.loads(exp_raw)
            if exps:
                break
            time.sleep(0.3)
        exp_id = exps[0]["expedientId"]

        for idx, item in enumerate(manifest, start=1):
            sid = item["sample_id"]
            pdf_path = ext_dir / item["file_path"]
            try:
                body, ctype = m3.encode_multipart(
                    {
                        "expedientId": exp_id,
                        "title": f"EXT_{sid}",
                        "documentCode": f"EXT-{sid}-{uuid.uuid4().hex[:6].upper()}",
                        "confidentiality": "INTERNAL",
                    },
                    "file",
                    pdf_path,
                )
                doc_res = m3.http_json(f"{api_base}/api/v1/documents", jwt, method="POST", body=body, content_type=ctype)
                ver_id = doc_res["latestVersionId"]
                summary = m3.http_json(f"{api_base}/api/v1/document-versions/{ver_id}/viewer-summary", jwt)
                warnings = summary.get("visualForgeryWarnings", []) or []
                embedded = summary.get("embeddedSignatures", []) or []
                codes = ";".join(str(w.get("vectorCode", "")) for w in warnings) if warnings else "NONE"
                # Tambien revisar si alguna firma incrustada reporto integridad criptografica rota
                any_broken = any((s.get("integrityIntact") is False or s.get("cryptographicallyValid") is False) for s in embedded if isinstance(s, dict))
                detected = (len(warnings) > 0) or any_broken
                if any_broken and "BROKEN_CRYPTO_SIG" not in codes:
                    codes = "BROKEN_CRYPTO_SIG" if codes == "NONE" else f"{codes};BROKEN_CRYPTO_SIG"
                chasca_results[sid] = {
                    "chasca_detected": "TRUE" if detected else "FALSE",
                    "chasca_warning_codes": codes,
                }
                print(
                    f"  [{idx:02d}/{len(manifest)}] {sid:<15} ({item['vector_family']:<17}) "
                    f"mal={str(item['is_malicious']):<5} -> Chasca={chasca_results[sid]['chasca_detected']:<5} codes={codes}",
                    flush=True,
                )
            except urllib.error.HTTPError as exc:
                err_txt = exc.read().decode("utf-8", errors="replace")
                # Si ingesta bloquea en modo fail-closed (HTTP 400/422) por manipulacion/estructura maliciosa
                chasca_results[sid] = {
                    "chasca_detected": "TRUE" if exc.code in (400, 422) else "ERR",
                    "chasca_warning_codes": f"INGEST_REJECTED_HTTP_{exc.code}:{err_txt[:80]}",
                }
                print(f"  [{idx:02d}/{len(manifest)}] {sid:<15} HTTP {exc.code}: {err_txt[:100]}", flush=True)
    finally:
        if proc is not None and proc.poll() is None:
            m5.sigkill_process(proc)
        if lf is not None:
            lf.close()
        try:
            mysql(f"DROP DATABASE IF EXISTS {LAB_DB};", db="")
        except Exception:
            pass
        shutil.rmtree(work_dir, ignore_errors=True)

    # Fusionar en exp3_external_corpus_matrix.csv
    if matrix_csv.exists():
        rows = list(csv.DictReader(matrix_csv.open("r", encoding="utf-8")))
        for r in rows:
            sid = r["sample_id"]
            if sid in chasca_results:
                r["chasca_detected"] = chasca_results[sid]["chasca_detected"]
                r["chasca_warning_codes"] = chasca_results[sid]["chasca_warning_codes"]
        fieldnames = list(rows[0].keys())
        with matrix_csv.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            w.writerows(rows)
        m3c.summarize("CORPUS EXTERNO RUB + IOFE (N=55, CON CH'ASCA EN VIVO)", rows)
    else:
        print("[WARN] Aun no existe exp3_external_corpus_matrix.csv; guardando chasca_external55_only.json")
        (ext_dir / "chasca_external55_only.json").write_text(json.dumps(chasca_results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
