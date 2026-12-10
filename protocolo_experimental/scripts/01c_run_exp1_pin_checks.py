#!/usr/bin/env python3
"""
01c_run_exp1_pin_checks.py
Verificación empírica EXP-1C sobre la instancia real de KILLAgent en escritorio:
  1. Solicita un signingIntent real (/api/v1/authentication/reauth-challenges) o lo lee de JSON.
  2. Abre el diálogo AntiKeyloggerKeypadDialog vía WebSocket SIGN_AUTH_CHALLENGE.
  3. Tras teclear un PIN ficticio (ej. 948271, SIN confirmar), captura pantalla (BitBlt / ImageGrab)
     para verificar WDA_EXCLUDEFROMCAPTURE.
  4. Tras pulsar Cancelar (0 intentos DNIe consumidos), ejecuta jcmd <PID> GC.heap_dump y busca
     ocurrencias ASCII / UTF-16LE / UTF-16BE del PIN ficticio en el volcado del heap.
  5. Registra las 2 filas reales (PIN-01, PIN-02) en datasets/exp1_killagent_adversarial.csv.
"""

import argparse
import csv
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from PIL import ImageGrab


def load_exp1_helpers():
    script_dir = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("exp1_mod", script_dir / "01_run_exp1_killagent.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.MinimalWsClient, mod.append_rows


def detect_killagent_pid(port: int = 3000) -> int | None:
    try:
        out = subprocess.check_output(["netstat", "-ano", "-p", "TCP"], text=True, encoding="utf-8", errors="replace")
        pattern = re.compile(rf"127\.0\.0\.1:{port}\s+\S+\s+LISTENING\s+(\d+)")
        for line in out.splitlines():
            m = pattern.search(line)
            if m:
                return int(m.group(1))
    except Exception:
        pass
    return None


def fetch_reauth_challenge(api_base: str, jwt: str) -> dict:
    url = f"{api_base.rstrip('/')}/api/v1/authentication/reauth-challenges"
    req = urllib.request.Request(
        url,
        data=b"",
        headers={
            "Authorization": f"Bearer {jwt}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} al solicitar /reauth-challenges: {body}") from exc


def count_pin_occurrences_in_hprof(hprof_path: Path, dummy_pin: str) -> tuple[int, dict[str, int], int]:
    needles = {
        "ascii": dummy_pin.encode("ascii"),
        "utf16le": dummy_pin.encode("utf-16le"),
        "utf16be": dummy_pin.encode("utf-16be"),
    }
    max_len = max(len(v) for v in needles.values())
    overlap_keep = max_len - 1
    counts = {k: 0 for k in needles}
    chunk_size = 8 * 1024 * 1024

    total_size = hprof_path.stat().st_size
    tail = b""
    offset_global = 0
    with hprof_path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            buf = tail + chunk
            tail_len = len(tail)
            for enc, needle in needles.items():
                start = 0
                while True:
                    pos = buf.find(needle, start)
                    if pos == -1:
                        break
                    # Evita contar dos veces coincidencias ya contadas en el bloque anterior
                    if offset_global == 0 or (pos + len(needle)) > tail_len:
                        counts[enc] += 1
                    start = pos + 1
            tail = buf[-overlap_keep:] if len(buf) >= overlap_keep else buf
            offset_global += len(chunk)

    return sum(counts.values()), counts, total_size


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    default_out = base_dir / "datasets" / "exp1_killagent_adversarial.csv"
    default_png = base_dir / "datasets" / "exp1c_wda_capture_proof.png"

    parser = argparse.ArgumentParser(description="Ejecuta EXP-1C (WDA_EXCLUDEFROMCAPTURE + Heap Dump de PIN).")
    parser.add_argument("--api-base", default="http://localhost:8080")
    parser.add_argument("--ws-url", default="wss://127.0.0.1:3000")
    parser.add_argument("--origin", default="http://localhost:5173")
    parser.add_argument("--insecure", action="store_true", help="Acepta certificado autofirmado de 127.0.0.1")
    parser.add_argument("--jwt", default="", help="Bearer JWT activo para emitir reauth-challenge")
    parser.add_argument("--challenge-json", default="", help="JSON alternativo con {nonce, signingIntent}")
    parser.add_argument("--pid", type=int, default=0, help="PID de KILLAgent (por defecto autodetectado en puerto 3000)")
    parser.add_argument("--dummy-pin", default="948271", help="PIN FICTICIO a teclear y CANCELAR (nunca el PIN real)")
    parser.add_argument("--jcmd-path", default=r"C:\Program Files\Java\jdk-21\bin\jcmd.exe")
    parser.add_argument("--captures", type=int, default=10, help="Numero de capturas BitBlt en distintos estados del dialogo (M6: >=10)")
    parser.add_argument("--heap-stages", type=int, default=3, choices=[1, 3], help="3 volcados .hprof: PRE_PIN, DURING_PIN y POST_CANCEL (M6: >=3)")
    parser.add_argument("--heap-only", action="store_true", help="Omite captura WDA (PIN-01) y solo re-verifica heap dump (PIN-02)")
    parser.add_argument("--out", default=str(default_out))
    parser.add_argument("--proof-png", default=str(default_png))
    args = parser.parse_args()

    jcmd = Path(args.jcmd_path)
    if not jcmd.exists():
        print(f"[ERROR] No se encontro jcmd.exe en {jcmd}", file=sys.stderr)
        sys.exit(1)

    pid = args.pid or detect_killagent_pid(3000)
    if not pid:
        print("[ERROR] No se detecto proceso escuchando en 127.0.0.1:3000. Pasa --pid <PID>.", file=sys.stderr)
        sys.exit(1)
    print(f"[EXP-1C] PID activo de KILLAgent en :3000 -> {pid}")

    if args.challenge_json:
        challenge_data = json.loads(Path(args.challenge_json).read_text(encoding="utf-8-sig"))
    elif args.jwt:
        challenge_data = fetch_reauth_challenge(args.api_base, args.jwt)
    else:
        jwt_in = input("[EXP-1C] Pega tu Bearer JWT activo de Ch'asca: ").strip()
        if not jwt_in:
            print("[ERROR] Se requiere --jwt o --challenge-json para obtener un signingIntent fresco.", file=sys.stderr)
            sys.exit(1)
        challenge_data = fetch_reauth_challenge(args.api_base, jwt_in)

    nonce = challenge_data.get("nonce") or challenge_data.get("challenge")
    signing_intent = challenge_data.get("signingIntent")
    if not nonce or not signing_intent:
        print("[ERROR] La respuesta no contiene nonce y signingIntent.", file=sys.stderr)
        sys.exit(1)

    MinimalWsClient, append_rows = load_exp1_helpers()
    ws = MinimalWsClient(args.ws_url, args.origin, insecure=args.insecure)
    ok, http_code, status_line = ws.connect()
    if not ok:
        print(f"[ERROR] Conexion WSS rechazada: HTTP {http_code} ({status_line})", file=sys.stderr)
        sys.exit(1)

    _op, _welcome = ws.recv_frame(timeout=3.0)
    print("\n" + "=" * 72)
    print(f"INSTRUCCIONES EXP-1C (PIN FICTICIO: {args.dummy_pin} — NO USES TU PIN REAL):")
    print("  1. Al presionar ENTER aqui, se abrira el teclado AntiKeylogger (timeout 30s).")
    print(f"  2. Haz clic en los digitos '{args.dummy_pin}' (SIN pulsar Confirmar).")
    print("  3. Con el teclado aun abierto y el PIN escrito, vuelve aqui y pulsa ENTER.")
    print("=" * 72)
    input("Presiona ENTER para lanzar el dialogo de PIN...")

    def take_heap_dump(stage_label: str) -> tuple[int, dict[str, int], int]:
        with tempfile.TemporaryDirectory(prefix=f"exp1c_{stage_label}_") as tmpdir:
            hp = Path(tmpdir) / f"killagent_{pid}_{stage_label}.hprof"
            print(f"[EXP-1C] Ejecutando jcmd {pid} GC.heap_dump ({stage_label}) ...")
            r = subprocess.run([str(jcmd), str(pid), "GC.heap_dump", str(hp)], capture_output=True, text=True)
            if r.returncode != 0 or not hp.exists():
                print(f"[ERROR] jcmd fallo en {stage_label} (code={r.returncode}): {r.stderr or r.stdout}", file=sys.stderr)
                sys.exit(1)
            hits, counts, sz = count_pin_occurrences_in_hprof(hp, args.dummy_pin)
            print(f"[EXP-1C] Heap {stage_label} ({sz:,} bytes): hits={hits} {counts}")
            return hits, counts, sz

    heap_results: list[tuple[str, int, dict[str, int], int]] = []
    if args.heap_stages == 3:
        h_pre, c_pre, b_pre = take_heap_dump("PRE_PIN")
        heap_results.append(("PRE_PIN", h_pre, c_pre, b_pre))

    req_id = f"exp1c-{uuid.uuid4()}"
    ws.send_text(json.dumps({
        "type": "SIGN_AUTH_CHALLENGE",
        "requestId": req_id,
        "nonce": nonce,
        "operationTitle": "Prueba EXP-1C Aislamiento PIN",
        "operationDescription": "Prueba de aislamiento de memoria (teclee digitos ficticios y pulse Cancelar)",
        "waitForCard": False,
        "signingIntent": signing_intent,
    }))

    capture_results: list[tuple[int, str, Path, int, int]] = []
    proof_path = Path(args.proof_png)
    if args.heap_only:
        print(f"\n>>> Teclea '{args.dummy_pin}' en el teclado visual (SIN confirmar)...")
        if args.heap_stages == 3:
            input("Presiona ENTER con los 6 digitos en pantalla para volcado DURING_PIN...")
            h_dur, c_dur, b_dur = take_heap_dump("DURING_PIN")
            heap_results.append(("DURING_PIN", h_dur, c_dur, b_dur))
        print(">>> Ahora haz clic en CANCELAR en el teclado...")
    else:
        stage_prompts = [
            "dialogo recien abierto (0 digitos)",
            "con 1 digito tecleado",
            "con 2 digitos tecleados",
            "con 3 digitos tecleados",
            "con 4 digitos tecleados",
            "con 5 digitos tecleados",
            f"con 6 digitos '{args.dummy_pin}' (SIN confirmar)",
            "con cursor sobre boton Confirmar (SIN clic)",
            "tras borrar 1 digito y volver a teclearlo",
            "con ventana en segundo plano / desenfocada",
        ]
        n_caps = max(1, args.captures)
        proof_path.parent.mkdir(parents=True, exist_ok=True)
        for cap_idx in range(1, n_caps + 1):
            st_desc = stage_prompts[(cap_idx - 1) % len(stage_prompts)]
            input(f"\n>>> [Captura {cap_idx}/{n_caps}] Coloca el teclado {st_desc} y presiona ENTER para BitBlt... ")
            shot = ImageGrab.grab(all_screens=True)
            cap_file = proof_path if cap_idx == 1 else proof_path.with_name(f"{proof_path.stem}_{cap_idx:02d}{proof_path.suffix}")
            shot.save(cap_file)
            capture_results.append((cap_idx, st_desc, cap_file, shot.width, shot.height))
            print(f"[EXP-1C] Captura {cap_idx}/{n_caps} guardada en: {cap_file}")
        if args.heap_stages == 3:
            h_dur, c_dur, b_dur = take_heap_dump("DURING_PIN")
            heap_results.append(("DURING_PIN", h_dur, c_dur, b_dur))
        print("\n>>> Ahora haz clic en CANCELAR en la ventana del teclado de PIN (0 intentos DNIe consumidos)...")

    ws_outcome = "NO_RESPONSE"
    try:
        while True:
            op, msg = ws.recv_frame(timeout=35.0)
            if op in (0x09, 0x0A):
                continue
            if op == 0x01:
                parsed = json.loads(msg)
                ws_outcome = f"{parsed.get('type')}:{parsed.get('errorCode', '')}"
                print(f"[EXP-1C] KILLAgent respondio: {ws_outcome}")
                break
            if op == 0x08:
                ws_outcome = msg
                break
    except Exception as exc:
        print(f"[WARN] Fin de espera WS ({exc}); ejecutando heap dump igualmente.")
    finally:
        ws.close()

    h_post, c_post, b_post = take_heap_dump("POST_CANCEL")
    heap_results.append(("POST_CANCEL", h_post, c_post, b_post))

    rows = []
    if not args.heap_only and capture_results:
        try:
            os.startfile(str(capture_results[0][2]))  # type: ignore[attr-defined]
        except Exception:
            pass

        ans = input(f"\n¿En las {len(capture_results)} capturas BitBlt guardadas, la ventana del teclado de PIN aparece AUSENTE/NEGRA (WDA_EXCLUDEFROMCAPTURE)? [S/n]: ").strip().lower()
        capture_blank = ans in ("", "s", "si", "sí", "y", "yes")
        for cap_idx, st_desc, cap_file, w, h in capture_results:
            rows.append({
                "variant_id": f"PIN-01-{cap_idx:02d}",
                "threat_class": "PIN_SCREEN_CAPTURE",
                "ablation_mode": "FULL",
                "origin_header": args.origin,
                "operation_type": "SIGN_AUTH_CHALLENGE",
                "intent_tamper_kind": "WDA_EXCLUDEFROMCAPTURE_BITBLT",
                "expected_error_code": "CAPTURE_BLANK",
                "actual_outcome": "SCREEN_EXCLUDED" if capture_blank else "WINDOW_VISIBLE",
                "actual_error_code": "NONE",
                "pin_leak_count": "NA",
                "screen_capture_blank": "TRUE" if capture_blank else "FALSE",
                "blocked_correctly": "TRUE" if capture_blank else "FALSE",
                "notes": f"state={st_desc}; proof={cap_file.name}; pid={pid}; size={w}x{h}",
            })

    for st_idx, (st_lbl, t_hits, e_cnts, h_bytes) in enumerate(heap_results, start=1):
        # En DURING_PIN con PIN aun en char[], podria existir 1 ocurrencia en el arreglo activo antes de limpiar;
        # en PRE_PIN y POST_CANCEL debe ser estrictamente 0 ocurrencias tras zeroizacion '\0'.
        expected_zero = (st_lbl != "DURING_PIN")
        ok_stage = (t_hits == 0) if expected_zero else (e_cnts.get("ascii", 0) == 0)
        rows.append({
            "variant_id": f"PIN-02-{st_idx:02d}",
            "threat_class": "PIN_HEAP_LEAK",
            "ablation_mode": "FULL",
            "origin_header": args.origin,
            "operation_type": "SIGN_AUTH_CHALLENGE",
            "intent_tamper_kind": f"JCMD_HEAP_DUMP_{st_lbl}",
            "expected_error_code": "ZERO_PIN_BYTES" if expected_zero else "NO_ASCII_STRING_PIN",
            "actual_outcome": "HEAP_CLEAN" if t_hits == 0 else f"HITS_{t_hits}_{st_lbl}",
            "actual_error_code": "NONE",
            "pin_leak_count": str(t_hits),
            "screen_capture_blank": "NA",
            "blocked_correctly": "TRUE" if ok_stage else "FALSE",
            "notes": f"stage={st_lbl}; dummy_pin_len={len(args.dummy_pin)}; hprof_bytes={h_bytes}; counts={e_cnts}; ws={ws_outcome}",
        })
    append_rows(Path(args.out), rows)
    print(f"\n[EXP-1C] Registradas {len(rows)} fila(s) real(es) en {args.out}")


if __name__ == "__main__":
    main()
