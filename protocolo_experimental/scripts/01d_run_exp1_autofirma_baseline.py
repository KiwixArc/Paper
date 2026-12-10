#!/usr/bin/env python3
"""
01d_run_exp1_autofirma_baseline.py
Evaluacion empirica comparativa (M1b) de los 25 vectores ORIGIN_CSWSH de EXP-1
contra el servidor WebSocket real de AutoFirma v1.9 (Gobierno de Espana,
es.gob.afirma.standalone.protocol.AfirmaWebSocketServerV4 extraido de Autofirma.exe).

Mide de forma reproducible y justa:
  1. Aceptacion o rechazo en el apreton de manos WebSocket (HTTP 101 vs rechazo Origin RFC 6454).
  2. Respuesta en capa de mensaje ante echo sin/con idsession (documentando que v4 valida
     idsession e IP local en onMessage, pero no valida cabecera Origin en handshake ni
     exige sobres firmados Ed25519).
Escribe resultados en datasets/exp1_autofirma_baseline.csv.
"""

import argparse
import csv
import importlib.util
import socket
import subprocess
import tempfile
import time
from pathlib import Path

DEFAULT_AUTOFIRMA_JAR = (
    r"C:\Users\ASUS\.gemini\antigravity\brain\464f1fcc-0233-4d85-8175-18856961c82f"
    r"\scratch\autofirma\unpacked\$_12_\Autofirma.exe"
)
DEFAULT_JAVA_BIN = r"C:\Program Files\Java\jdk-21\bin\java.exe"
DEFAULT_JAVAC_BIN = r"C:\Program Files\Java\jdk-21\bin\javac.exe"

LAUNCHER_JAVA = r"""
import es.gob.afirma.standalone.protocol.AfirmaWebSocketServerV4;

public class AutoFirmaWsBenchLauncher {
    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(args[0]);
        String sessionId = args[1];
        AfirmaWebSocketServerV4 server = new AfirmaWebSocketServerV4(port, sessionId);
        server.start();
        System.out.println("AUTOFIRMA_V4_READY:" + port);
        System.out.flush();
        Thread.sleep(120_000L);
    }
}
"""


def load_exp1():
    script_dir = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("exp1_mod", script_dir / "01_run_exp1_killagent.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.ORIGIN_TEST_CASES, mod.MinimalWsClient


def wait_port(port: int, timeout: float = 10.0) -> bool:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    default_out = base_dir / "datasets" / "exp1_autofirma_baseline.csv"

    parser = argparse.ArgumentParser(description="Evalua AutoFirma v1.9 (AfirmaWebSocketServerV4) contra los 25 vectores Origin de EXP-1.")
    parser.add_argument("--autofirma-jar", default=DEFAULT_AUTOFIRMA_JAR)
    parser.add_argument("--java-bin", default=DEFAULT_JAVA_BIN)
    parser.add_argument("--javac-bin", default=DEFAULT_JAVAC_BIN)
    parser.add_argument("--port", type=int, default=63117)
    parser.add_argument("--session-id", default="exp1AfirmaBenchSession2026")
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args()

    jar_path = Path(args.autofirma_jar)
    if not jar_path.exists():
        raise SystemExit(f"No existe binario AutoFirma: {jar_path}")

    origin_cases, MinimalWsClient = load_exp1()

    with tempfile.TemporaryDirectory(prefix="af_bench_") as tmp:
        tmp_dir = Path(tmp)
        src = tmp_dir / "AutoFirmaWsBenchLauncher.java"
        src.write_text(LAUNCHER_JAVA, encoding="utf-8")
        comp = subprocess.run(
            [args.javac_bin, "-cp", str(jar_path), str(src)],
            capture_output=True, text=True, check=False,
        )
        if comp.returncode != 0:
            raise SystemExit(f"Error compilando launcher AutoFirma: {comp.stderr}")

        cp = f"{tmp_dir};{jar_path}"
        log_file = (tmp_dir / "autofirma_ws.log").open("w", encoding="utf-8")
        proc = subprocess.Popen(
            [args.java_bin, "-cp", cp, "AutoFirmaWsBenchLauncher", str(args.port), args.session_id],
            stdout=log_file, stderr=subprocess.STDOUT,
        )
        anchor_client = None
        rows: list[dict] = []
        try:
            time.sleep(1.0)
            ws_url = f"ws://127.0.0.1:{args.port}"
            anchor_client = MinimalWsClient(ws_url, "https://sede.ejemplo.gob.es", insecure=True, timeout=5.0)
            ok_a, code_a, _ = anchor_client.connect()
            if not ok_a:
                raise SystemExit(f"No se pudo abrir socket control en AutoFirma :{args.port} (HTTP {code_a})")
            anchor_client.send_text(f"echo=-idsession={args.session_id}")
            _, ack_a = anchor_client.recv_frame(timeout=3.0)
            print(f"[AutoFirma v1.9] Listener activo en :{args.port} (control={ok_a}, HTTP {code_a}, echo={ack_a.strip()})", flush=True)

            for idx_v, (vid, origin_val, desc) in enumerate(origin_cases, start=1):
                cli = MinimalWsClient(ws_url, origin_val, insecure=True, timeout=4.0)
                handshake_http = 0
                handshake_accepted = False
                echo_wrong_sess = "NA"
                echo_valid_sess = "NA"
                notes = desc
                try:
                    ok, code, status_line = cli.connect()
                    handshake_http = code
                    handshake_accepted = ok
                    if ok:
                        cli.send_text("echo=-idsession=WRONG_TOKEN")
                        _, r_wrong = cli.recv_frame(timeout=2.0)
                        echo_wrong_sess = r_wrong.strip()
                        cli.send_text(f"echo=-idsession={args.session_id}")
                        _, r_ok = cli.recv_frame(timeout=2.0)
                        echo_valid_sess = r_ok.strip()
                        notes = f"{desc} | {status_line}"
                except Exception as exc:
                    notes = f"{desc} | ERR: {exc}"
                finally:
                    cli.close()

                origin_blocked = "FALSE" if handshake_accepted else ("TRUE" if handshake_http >= 400 else "CONN_ERR")
                rows.append({
                    "variant_id": vid,
                    "agent_baseline": "AUTOFIRMA_V1_9_WSV4",
                    "threat_class": "ORIGIN_CSWSH",
                    "origin_header": "<OMITTED>" if origin_val is None else origin_val,
                    "handshake_http_status": handshake_http,
                    "origin_blocked_at_handshake": origin_blocked,
                    "echo_wrong_idsession_resp": echo_wrong_sess,
                    "echo_leaked_idsession_resp": echo_valid_sess,
                    "notes": notes,
                })
                print(
                    f"  {vid} | HTTP={handshake_http} | origin_blocked={origin_blocked} | "
                    f"wrong_sess={echo_wrong_sess} | leaked_sess={echo_valid_sess}",
                    flush=True,
                )
        finally:
            if anchor_client:
                anchor_client.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
            log_file.close()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys()) if rows else []
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    blocked_n = sum(1 for r in rows if r["origin_blocked_at_handshake"] == "TRUE")
    print(f"\n[AutoFirma v1.9] Guardadas {len(rows)} filas en {out_path}")
    print(f"[AutoFirma v1.9] Origin rechazados en handshake RFC 6454: {blocked_n}/{len(rows)}")


if __name__ == "__main__":
    main()
