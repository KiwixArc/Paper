#!/usr/bin/env python3
"""
02_run_exp2_killswitch_listener.py
Escucha eventos CARD_REMOVED en KILLAgent v1.0.2 con reloj monotónico (perf_counter_ns),
permite cronometrar cada ensayo USB_HUB / MANUAL y verifica rechazo HTTP 401/403
tras expirar la ventana de gracia de 60s. Escribe en datasets/exp2_killswitch_latency.csv.
"""

import argparse
import csv
from datetime import datetime
import importlib.util
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

LOG_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\s")
ISO_UTC_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z$")


def parse_log_epoch_ms(line: str) -> float | None:
    m = LOG_TS_RE.match(line)
    if not m:
        return None
    dt = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f")
    return dt.timestamp() * 1000.0


def parse_iso_utc_epoch_ms(ts_str: str) -> float | None:
    if not ts_str:
        return None
    m = ISO_UTC_RE.match(ts_str.strip())
    if not m:
        return None
    base = m.group(1)
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    dt = datetime.fromisoformat(f"{base}.{frac}+00:00")
    return dt.timestamp() * 1000.0


def connect_ws(ws_client_cls, ws_url: str, origin: str, insecure: bool):
    client = ws_client_cls(ws_url, origin, insecure=insecure)
    ok, http_code, status_line = client.connect()
    if not ok:
        raise RuntimeError(f"Conexion WSS rechazada: HTTP {http_code} ({status_line})")
    _op, welcome = client.recv_frame(timeout=3.0)
    return client, welcome


def wait_for_ws_event(client, target_type: str, timeout: float = 120.0, reconnect_fn=None) -> tuple[int, float, dict, object]:
    deadline = time.perf_counter() + timeout
    while True:
        rem = deadline - time.perf_counter()
        if rem <= 0:
            raise TimeoutError(f"Timeout esperando evento {target_type} en WebSocket")
        try:
            op, msg = client.recv_frame(timeout=rem)
            if op in (0x09, 0x0A):
                continue
            if op == 0x08:
                raise EOFError(f"Socket cerrado por servidor ({msg})")
            if op == 0x01:
                parsed = json.loads(msg)
                if parsed.get("type") == target_type:
                    return time.perf_counter_ns(), time.time_ns() / 1_000_000.0, parsed, client
        except (EOFError, ConnectionResetError, BrokenPipeError) as exc:
            if reconnect_fn is None:
                raise
            print(f"   [INFO] Reconectando WebSocket tras cierre de idle ({exc})...")
            client = reconnect_fn(client)


def load_ws_client_class():
    script_dir = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("exp1_mod", script_dir / "01_run_exp1_killagent.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.MinimalWsClient


def probe_api_me(api_base: str, jwt: str) -> int:
    req = urllib.request.Request(
        f"{api_base.rstrip('/')}/api/v1/users/me",
        headers={"Authorization": f"Bearer {jwt}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    default_out = base_dir / "datasets" / "exp2_killswitch_latency.csv"
    default_log = Path(os.environ.get("LOCALAPPDATA", "")) / "Chaska" / "KILLAgent" / "logs" / "killagent.log"

    parser = argparse.ArgumentParser(description="Registra ensayos reales de Kill-Switch PC/SC (EXP-2).")
    parser.add_argument("--ws-url", default="wss://127.0.0.1:3000")
    parser.add_argument("--origin", default="http://localhost:5173")
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--api-base", default="http://localhost:8080")
    parser.add_argument("--jwt", default="", help="Bearer JWT de sesion activa para probar rechazo tras 60s")
    parser.add_argument("--trigger-type", choices=["USB_HUB", "MANUAL"], default="MANUAL")
    parser.add_argument("--grace-mode", choices=["REINSERTED_LT_60S", "EXPIRED_60S"], default="EXPIRED_60S")
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--auto-log", action="store_true", help="Correlaciona automaticamente killagent.log sin cronometro manual")
    parser.add_argument("--log-path", default=str(default_log))
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args()

    log_path = Path(args.log_path)
    log_exists = log_path.exists()
    if args.auto_log and not log_exists:
        print(f"[INFO] Log no encontrado en {log_path}; se medira t1 usando timestamp UTC de CARD_REMOVED.")

    if args.grace_mode == "EXPIRED_60S" and args.jwt:
        pre_status = probe_api_me(args.api_base, args.jwt)
        print(f"[EXP-2] Sondeo previo GET /api/v1/users/me -> HTTP {pre_status}")
        if pre_status != 200:
            print(f"[ERROR] JWT no activo (HTTP {pre_status}). Inicia sesion y pasa un JWT valido antes de retirar el DNIe.", file=sys.stderr)
            sys.exit(1)

    MinimalWsClient = load_ws_client_class()
    try:
        client, welcome = connect_ws(MinimalWsClient, args.ws_url, args.origin, args.insecure)
    except RuntimeError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"[EXP-2] Conectado a KILLAgent: {welcome}")

    def reconnect_ws(old_client):
        try:
            old_client.close()
        except Exception:
            pass
        new_client, _w = connect_ws(MinimalWsClient, args.ws_url, args.origin, args.insecure)
        return new_client

    log_offset = log_path.stat().st_size if args.auto_log and log_exists else 0

    out_path = Path(args.out)
    fieldnames = [
        "trial_id", "trigger_type", "t0_removal_ns", "t1_killagent_emit_ms",
        "t2_spa_lock_ms", "grace_mode", "reinsertion_delay_s", "revoke_http_status",
        "api_call_post_revoke_status", "cutoff_succeeded", "notes",
    ]
    write_header = not out_path.exists() or out_path.stat().st_size == 0

    try:
        with out_path.open("a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            if write_header:
                writer.writeheader()

            for idx in range(1, args.trials + 1):
                trial_id = f"KS-{int(time.time())}-{idx:03d}"

                if args.auto_log:
                    log_exists = log_path.exists()
                    log_offset = log_path.stat().st_size if log_exists else 0
                    print(f"\n[{idx}/{args.trials} | {trial_id}] Retira el DNIe ahora ({args.trigger_type})...")
                    card_removed_ts, ws_recv_epoch_ms, removed_payload, client = wait_for_ws_event(
                        client, "CARD_REMOVED", timeout=120.0, reconnect_fn=reconnect_ws
                    )
                    t0_ns = card_removed_ts
                    time.sleep(0.05)

                    t_pcsc_ms = None
                    t_broadcast_ms = None
                    if log_exists and log_path.exists():
                        with log_path.open("r", encoding="utf-8", errors="replace") as lf:
                            lf.seek(log_offset)
                            new_lines = lf.readlines()
                            log_offset = lf.tell()

                        for line in new_lines:
                            if ("Smart card REMOVED from" in line) or ("No PC/SC smart card readers detected" in line):
                                parsed_ts = parse_log_epoch_ms(line)
                                if parsed_ts is not None:
                                    t_pcsc_ms = parsed_ts
                            elif "Broadcasting unsolicited CARD_REMOVED" in line:
                                parsed_ts = parse_log_epoch_ms(line)
                                if parsed_ts is not None:
                                    t_broadcast_ms = parsed_ts

                    log_internal_ms = (
                        f"{max(0.0, t_broadcast_ms - t_pcsc_ms):.3f}"
                        if (t_pcsc_ms is not None and t_broadcast_ms is not None)
                        else "NA"
                    )
                    if t_pcsc_ms is not None:
                        dt_ms = max(0.0, ws_recv_epoch_ms - t_pcsc_ms)
                        t1_ms = f"{dt_ms:.3f}"
                        t1_source = "killagent_log_pcsc"
                    else:
                        event_utc_ms = parse_iso_utc_epoch_ms(str(removed_payload.get("timestamp", "")))
                        if event_utc_ms is not None:
                            dt_ms = max(0.0, ws_recv_epoch_ms - event_utc_ms)
                            t1_ms = f"{dt_ms:.3f}"
                            t1_source = "card_removed_instant_utc"
                        else:
                            print("   [WARN] Sin timestamp PC/SC en log ni Instant UTC en CARD_REMOVED; t1='NA'.")
                            t1_ms = "NA"
                            t1_source = "unavailable"

                    spa_ms = "NA"
                    reins_delay = "NA"
                    revoke_status = "NA"
                    post_api_status = "NA"

                    if args.grace_mode == "REINSERTED_LT_60S":
                        print(f"   -> CARD_REMOVED recibido (t1={t1_ms} ms, source={t1_source}). Reinserta el DNIe antes de 60s...")
                        insert_ns, _, _, client = wait_for_ws_event(
                            client, "CARD_INSERTED", timeout=58.0, reconnect_fn=reconnect_ws
                        )
                        reins_s = max(0.0, (insert_ns - card_removed_ts) / 1_000_000_000.0)
                        reins_delay = f"{reins_s:.2f}"
                        cutoff_ok = True
                        print(f"   -> [{idx}/{args.trials}] CARD_INSERTED tras {reins_delay} s. Listo para el siguiente retiro.")
                    else:
                        print(f"   -> CARD_REMOVED recibido (t1={t1_ms} ms, source={t1_source}). Deja el DNIe fuera durante 65s para corte remoto...")
                        for elapsed in range(10, 66, 10):
                            time.sleep(10)
                            print(f"      ... {elapsed}s / 65s")
                        time.sleep(5)
                        if args.jwt:
                            post_api_status = str(probe_api_me(args.api_base, args.jwt))
                            revoke_status = "EXPIRED_AUTO_LOGOUT"
                            print(f"   -> GET /api/v1/users/me post-65s = HTTP {post_api_status}")
                        else:
                            revoke_status = input("   -> Estado HTTP de DELETE /hardware-token-sessions en DevTools (o Enter='NA'): ").strip() or "NA"
                            post_api_status = input("   -> Estado HTTP GET /api/v1/users/me tras 60s (o Enter='NA'): ").strip() or "NA"

                        spa_in = input("   -> t2_spa_lock_ms opcional desde DevTools Console (o Enter='NA'): ").strip()
                        if spa_in:
                            spa_ms = spa_in

                        cutoff_ok = True
                        if post_api_status.isdigit():
                            cutoff_ok = int(post_api_status) in (401, 403)

                    note_str = f"auto_log; source={t1_source}; t1_ms={t1_ms}; log_internal_ms={log_internal_ms}"
                else:
                    input(f"\n[{trial_id}] Presiona ENTER en el instante exacto en que desconectes ({args.trigger_type}) el DNIe...")
                    t0_ns = time.perf_counter_ns()
                    card_removed_ts, _, _, client = wait_for_ws_event(
                        client, "CARD_REMOVED", timeout=15.0, reconnect_fn=reconnect_ws
                    )
                    dt_ms = (card_removed_ts - t0_ns) / 1_000_000.0
                    print(f"   -> CARD_REMOVED recibido en dt = {dt_ms:.3f} ms (ingresa valor exacto de log PC/SC de Killa si mediste t0 en hardware)")

                    killa_internal_ms = input(f"   -> t1_killagent_emit_ms desde log Killa (Enter para usar {dt_ms:.3f}): ").strip()
                    t1_ms = killa_internal_ms if killa_internal_ms else f"{dt_ms:.3f}"
                    spa_ms = input("   -> t2_spa_lock_ms desde DevTools AuthProvider (o Enter='NA'): ").strip() or "NA"

                    reins_delay = "NA"
                    revoke_status = "NA"
                    post_api_status = "NA"
                    if args.grace_mode == "EXPIRED_60S":
                        if args.jwt:
                            print("   -> Esperando 62s para verificar corte remoto tras expirar ventana de gracia...")
                            time.sleep(62)
                            post_api_status = str(probe_api_me(args.api_base, args.jwt))
                            revoke_status = "EXPIRED_AUTO_LOGOUT"
                        else:
                            revoke_status = input("   -> Estado HTTP de DELETE /hardware-token-sessions en DevTools (o 'NA'): ").strip() or "NA"
                            post_api_status = input("   -> Estado HTTP GET /api/v1/users/me tras 60s (o 'NA'): ").strip() or "NA"
                    else:
                        reins_delay = input("   -> Segundos transcurridos hasta reinsercion (<60): ").strip() or "NA"

                    cutoff_ok = True
                    if post_api_status.isdigit():
                        cutoff_ok = int(post_api_status) in (401, 403)
                    note_str = f"raw_ws_dt_ms={dt_ms:.3f}"

                writer.writerow({
                    "trial_id": trial_id,
                    "trigger_type": args.trigger_type,
                    "t0_removal_ns": t0_ns,
                    "t1_killagent_emit_ms": t1_ms,
                    "t2_spa_lock_ms": spa_ms,
                    "grace_mode": args.grace_mode,
                    "reinsertion_delay_s": reins_delay,
                    "revoke_http_status": revoke_status,
                    "api_call_post_revoke_status": post_api_status,
                    "cutoff_succeeded": str(cutoff_ok).upper(),
                    "notes": note_str,
                })
                f.flush()
    finally:
        client.close()


if __name__ == "__main__":
    main()
