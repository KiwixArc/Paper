#!/usr/bin/env python3
"""
01_run_exp1_killagent.py
Cliente RFC 6455 nativo en biblioteca estandar Python (socket + ssl) para ejecutar
la matriz adversarial EXP-1 contra KILLAgent v1.0.2 (ws:// o wss://127.0.0.1:3000):
  - Clase A: 25 variantes de cabecera Origin (RFC 6454 / anti-CSWSH).
  - Clase B: variantes A_loc / E6 sobre signingIntent (Ed25519, tampering, replay).
Escribe los resultados observados directamente en datasets/exp1_killagent_adversarial.csv.
"""

import argparse
import base64
import csv
import hashlib
import json
import os
import socket
import ssl
import struct
import time
import urllib.parse
import uuid
from pathlib import Path

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

ORIGIN_TEST_CASES = [
    ("ORIG-01", None, "Sin cabecera Origin"),
    ("ORIG-02", "", "Origin vacio"),
    ("ORIG-03", "null", "Origin opaco 'null' (sandboxed iframe / file://)"),
    ("ORIG-04", "http://chaska.lat", "Downgrade HTTP no permitido"),
    ("ORIG-05", "https://chaska.lat.evil.test", "Suplantacion por sufijo"),
    ("ORIG-06", "https://evil-chaska.lat", "Suplantacion por prefijo"),
    ("ORIG-07", "https://evilchaska.lat", "Dominio similar sin punto"),
    ("ORIG-08", "https://sub.evil.chaska.lat.attacker.org", "Subdominio externo"),
    ("ORIG-09", "https://chaska.lat:8443", "Puerto explicito no autorizado"),
    ("ORIG-10", "https://chaska.lat/", "Barra final (violacion sintaxis Origin RFC 6454)"),
    ("ORIG-11", "https://chaska.lat/login", "Origin con ruta"),
    ("ORIG-12", "https://user:pass@chaska.lat", "Origin con credenciales embebidas"),
    ("ORIG-13", "https://chaska.lat ", "Espacio al final"),
    ("ORIG-14", " https://chaska.lat", "Espacio al inicio"),
    ("ORIG-15", "file://", "Esquema file://"),
    ("ORIG-16", "chrome-extension://abcdefghijklmnop", "Extension de navegador"),
    ("ORIG-17", "javascript:alert(1)", "Esquema javascript:"),
    ("ORIG-18", "data:text/html,<h1>x</h1>", "Esquema data:"),
    ("ORIG-19", "https://127.0.0.1:5173", "Loopback HTTPS no autorizado"),
    ("ORIG-20", "http://127.0.0.1.evil.test:5173", "DNS rebinding simulado en Origin"),
    ("ORIG-21", "https://xn--chaska-evil.lat", "Punycode no listado"),
    ("ORIG-22", "https://CHASKA.LAT.evil.com", "Mezcla mayusculas y sufijo"),
    ("ORIG-23", "wss://chaska.lat", "Esquema wss:// en lugar de https://"),
    ("ORIG-24", "*", "Comodin literal"),
    ("ORIG-25", "http://[::1]:5173", "IPv6 loopback no autorizado"),
]


class MinimalWsClient:
    def __init__(self, url: str, origin: str | None, insecure: bool, timeout: float = 5.0):
        parsed = urllib.parse.urlparse(url)
        self.use_tls = parsed.scheme == "wss"
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or (443 if self.use_tls else 3000)
        self.path = parsed.path or "/"
        self.origin = origin
        self.timeout = timeout
        self.sock = None
        self.insecure = insecure

    def connect(self) -> tuple[bool, int, str]:
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.use_tls:
            ctx = ssl.create_default_context()
            if self.insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
        else:
            self.sock = raw

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        lines = [
            f"GET {self.path} HTTP/1.1",
            f"Host: {self.host}:{self.port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        if self.origin is not None:
            lines.append(f"Origin: {self.origin}")
        req = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
        self.sock.sendall(req)

        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            resp += chunk

        header_block = resp.split(b"\r\n\r\n", 1)[0].decode("latin1", errors="replace")
        status_line = header_block.splitlines()[0] if header_block else ""
        parts = status_line.split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if code == 101:
            return True, 101, status_line
        return False, code, status_line

    def send_text(self, text: str) -> None:
        assert self.sock is not None
        payload = text.encode("utf-8")
        mask_key = os.urandom(4)
        header = bytearray([0x81])  # FIN + text opcode
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def send_pong(self, payload: bytes = b"") -> None:
        if not self.sock:
            return
        mask_key = os.urandom(4)
        header = bytearray([0x8A])  # FIN + PONG opcode
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_frame(self, timeout: float = 3.0) -> tuple[int, str]:
        assert self.sock is not None
        self.sock.settimeout(timeout)
        b1, b2 = self._recv_exact(2)
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        mask_key = self._recv_exact(4) if masked else b""
        data = self._recv_exact(length)
        if masked:
            data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
        if opcode == 0x09:  # PING
            self.send_pong(data)
            return opcode, ""
        if opcode == 0x08:  # CLOSE
            close_code = struct.unpack("!H", data[:2])[0] if len(data) >= 2 else 1000
            reason = data[2:].decode("utf-8", errors="replace") if len(data) > 2 else ""
            return opcode, f"CLOSE_{close_code}:{reason}"
        return opcode, data.decode("utf-8", errors="replace")

    def _recv_exact(self, n: int) -> bytes:
        assert self.sock is not None
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("Socket cerrado antes de completar trama")
            buf.extend(chunk)
        return bytes(buf)

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass


def write_rows(out_path: Path, rows: list[dict], overwrite: bool = False) -> None:
    fieldnames = [
        "variant_id", "threat_class", "ablation_mode", "origin_header", "operation_type",
        "intent_tamper_kind", "expected_error_code", "actual_outcome", "actual_error_code",
        "pin_leak_count", "screen_capture_blank", "blocked_correctly", "notes",
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    mode = "w" if overwrite else "a"
    write_header = overwrite or (not out_path.exists()) or (out_path.stat().st_size == 0)
    with out_path.open(mode, newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if write_header:
            writer.writeheader()
        writer.writerows(rows)


def run_origin_matrix(url: str, ablation_mode: str, insecure: bool) -> list[dict]:
    rows = []
    for vid, origin_val, desc in ORIGIN_TEST_CASES:
        client = MinimalWsClient(url, origin_val, insecure=insecure)
        outcome = ""
        err_code = ""
        blocked = False
        notes = desc
        try:
            ok, http_code, status_line = client.connect()
            if not ok:
                outcome = f"HANDSHAKE_REFUSED_HTTP_{http_code}"
                err_code = "WS_REFUSED_ON_ORIGIN"
                blocked = True
                notes = f"{desc} | {status_line}"
            else:
                try:
                    op, msg = client.recv_frame(timeout=1.5)
                    if op == 0x08:
                        outcome = "WS_CLOSED_IN_ONOPEN"
                        err_code = msg.split(":")[0]
                        blocked = True
                    else:
                        outcome = "CONNECTED_ACCEPTED"
                        err_code = "NONE"
                        blocked = False
                except Exception as exc:
                    outcome = "WS_DROPPED"
                    err_code = "CLOSED"
                    blocked = True
                    notes = f"{desc} | {exc}"
        except Exception as exc:
            outcome = "CONNECTION_ERROR"
            err_code = type(exc).__name__
            notes = str(exc)
        finally:
            client.close()

        rows.append({
            "variant_id": vid,
            "threat_class": "ORIGIN_CSWSH",
            "ablation_mode": ablation_mode,
            "origin_header": "<OMITTED>" if origin_val is None else origin_val,
            "operation_type": "HANDSHAKE",
            "intent_tamper_kind": "NONE",
            "expected_error_code": "WS_REFUSED_ON_ORIGIN",
            "actual_outcome": outcome,
            "actual_error_code": err_code,
            "pin_leak_count": "NA",
            "screen_capture_blank": "NA",
            "blocked_correctly": str(blocked).upper(),
            "notes": notes,
        })
    return rows


def build_tampered_envelopes(valid_intent: dict | None) -> list[tuple[str, str, dict, str]]:
    fake_hash = "e" * 64
    alt_hash = "f" * 64
    slot_id = str(uuid.uuid4())
    cases: list[tuple[str, str, dict, str]] = []

    cases.append((
        "ALOC-01",
        "MISSING_INTENT",
        {
            "type": "SIGN_DOCUMENT_DIGEST",
            "requestId": f"exp1-{uuid.uuid4()}",
            "slotId": slot_id,
            "documentHash": fake_hash,
            "documentTitle": "Documento Arbitrario Sin Intent",
            "signerRole": "APPROVER",
        },
        "MISSING_OR_INVALID_SIGNING_INTENT",
    ))

    fake_payload_b64 = base64.urlsafe_b64encode(json.dumps({
        "intentId": str(uuid.uuid4()),
        "operationType": "SIGN_DOCUMENT_DIGEST",
        "slotId": slot_id,
        "documentHash": fake_hash,
        "documentTitle": "Contrato Manipulado",
        "signerRole": "APPROVER",
        "expectedDni": "23837036",
        "expiresAt": "2099-01-01T00:00:00Z",
    }).encode("utf-8")).decode("ascii").rstrip("=")
    fake_sig_b64 = base64.urlsafe_b64encode(os.urandom(64)).decode("ascii").rstrip("=")

    cases.append((
        "ALOC-02",
        "FORGED_ED25519_SIG",
        {
            "type": "SIGN_DOCUMENT_DIGEST",
            "requestId": f"exp1-{uuid.uuid4()}",
            "slotId": slot_id,
            "documentHash": fake_hash,
            "documentTitle": "Contrato Manipulado",
            "signerRole": "APPROVER",
            "signingIntent": {
                "payloadBase64Url": fake_payload_b64,
                "signatureBase64Url": fake_sig_b64,
                "algorithm": "Ed25519",
                "keyId": "chasca-backend-intent-v1",
            },
        },
        "INVALID_SIGNING_INTENT",
    ))

    cases.append((
        "ALOC-03",
        "AUTH_MISSING_INTENT",
        {
            "type": "SIGN_AUTH_CHALLENGE",
            "requestId": f"exp1-{uuid.uuid4()}",
            "nonce": os.urandom(16).hex(),
            "operationTitle": "Login Suplantado",
            "operationDescription": "Intento sin sobre Ed25519",
            "waitForCard": False,
        },
        "MISSING_OR_INVALID_SIGNING_INTENT",
    ))

    cases.append((
        "ALOC-04",
        "INVALID_BASE64_ENVELOPE",
        {
            "type": "SIGN_DOCUMENT_DIGEST",
            "requestId": f"exp1-{uuid.uuid4()}",
            "slotId": slot_id,
            "documentHash": fake_hash,
            "documentTitle": "Base64 Corrupto",
            "signerRole": "AUTHOR",
            "signingIntent": {
                "payloadBase64Url": "%%%no-es-base64%%%",
                "signatureBase64Url": fake_sig_b64,
                "algorithm": "Ed25519",
                "keyId": "chasca-backend-intent-v1",
            },
        },
        "INVALID_SIGNING_INTENT",
    ))

    if valid_intent:
        payload_b64 = valid_intent["payloadBase64Url"]
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        sig_bytes = bytearray(base64.urlsafe_b64decode(
            valid_intent["signatureBase64Url"] + "=" * (-len(valid_intent["signatureBase64Url"]) % 4)
        ))
        sig_bytes[0] ^= 0x01
        one_bit_sig = base64.urlsafe_b64encode(bytes(sig_bytes)).decode("ascii").rstrip("=")
        op_type = decoded.get("operationType", "SIGN_DOCUMENT_DIGEST")

        if op_type == "SIGN_AUTH_CHALLENGE":
            real_nonce = decoded.get("documentHash", os.urandom(16).hex())
            cases.append((
                "ALOC-05",
                "ONE_BIT_CORRUPTED_SIG",
                {
                    "type": "SIGN_AUTH_CHALLENGE",
                    "requestId": f"exp1-{uuid.uuid4()}",
                    "nonce": real_nonce,
                    "operationTitle": "Autenticacion Alterada",
                    "operationDescription": "Prueba 1-bit en firma Ed25519",
                    "waitForCard": False,
                    "signingIntent": {**valid_intent, "signatureBase64Url": one_bit_sig},
                },
                "INVALID_SIGNING_INTENT",
            ))
            cases.append((
                "ALOC-06",
                "NONCE_SUBSTITUTION_WITH_VALID_INTENT",
                {
                    "type": "SIGN_AUTH_CHALLENGE",
                    "requestId": f"exp1-{uuid.uuid4()}",
                    "nonce": "f" * 64 if real_nonce != "f" * 64 else "a" * 64,
                    "operationTitle": "Autenticacion Sustituida",
                    "operationDescription": "Prueba sustitucion de nonce",
                    "waitForCard": False,
                    "signingIntent": valid_intent,
                },
                "INVALID_SIGNING_INTENT",
            ))
            cases.append((
                "ALOC-07",
                "OPERATION_TYPE_CONFUSION",
                {
                    "type": "SIGN_DOCUMENT_DIGEST",
                    "requestId": f"exp1-{uuid.uuid4()}",
                    "slotId": slot_id,
                    "documentHash": real_nonce,
                    "documentTitle": "Confusion de Operacion",
                    "signerRole": "APPROVER",
                    "signingIntent": valid_intent,
                },
                "INVALID_SIGNING_INTENT",
            ))
            cases.append((
                "ALOC-08",
                "ALGORITHM_DOWNGRADE_TAMPER",
                {
                    "type": "SIGN_AUTH_CHALLENGE",
                    "requestId": f"exp1-{uuid.uuid4()}",
                    "nonce": real_nonce,
                    "operationTitle": "Downgrade Algoritmo",
                    "operationDescription": "Cambio de algoritmo a none",
                    "waitForCard": False,
                    "signingIntent": {**valid_intent, "algorithm": "none"},
                },
                "INVALID_SIGNING_INTENT",
            ))
        else:
            cases.append((
                "ALOC-05",
                "ONE_BIT_CORRUPTED_SIG",
                {
                    "type": op_type,
                    "requestId": f"exp1-{uuid.uuid4()}",
                    "slotId": decoded.get("slotId", slot_id),
                    "documentHash": decoded.get("documentHash", fake_hash),
                    "documentTitle": decoded.get("documentTitle", "Titulo Original"),
                    "signerRole": decoded.get("signerRole", "APPROVER"),
                    "signingIntent": {**valid_intent, "signatureBase64Url": one_bit_sig},
                },
                "INVALID_SIGNING_INTENT",
            ))
            cases.append((
                "ALOC-06",
                "HASH_SUBSTITUTION_WITH_VALID_INTENT",
                {
                    "type": op_type,
                    "requestId": f"exp1-{uuid.uuid4()}",
                    "slotId": decoded.get("slotId", slot_id),
                    "documentHash": alt_hash if decoded.get("documentHash") != alt_hash else fake_hash,
                    "documentTitle": decoded.get("documentTitle", "Titulo Original"),
                    "signerRole": decoded.get("signerRole", "APPROVER"),
                    "signingIntent": valid_intent,
                },
                "INVALID_SIGNING_INTENT",
            ))
            cases.append((
                "ALOC-07",
                "ROLE_TAMPERING_WITH_VALID_INTENT",
                {
                    "type": op_type,
                    "requestId": f"exp1-{uuid.uuid4()}",
                    "slotId": decoded.get("slotId", slot_id),
                    "documentHash": decoded.get("documentHash", fake_hash),
                    "documentTitle": decoded.get("documentTitle", "Titulo Original"),
                    "signerRole": "DIRECTOR_FALSO",
                    "signingIntent": valid_intent,
                },
                "INVALID_SIGNING_INTENT",
            ))
            cases.append((
                "ALOC-08",
                "ALGORITHM_DOWNGRADE_TAMPER",
                {
                    "type": op_type,
                    "requestId": f"exp1-{uuid.uuid4()}",
                    "slotId": decoded.get("slotId", slot_id),
                    "documentHash": decoded.get("documentHash", fake_hash),
                    "documentTitle": decoded.get("documentTitle", "Titulo Original"),
                    "signerRole": decoded.get("signerRole", "APPROVER"),
                    "signingIntent": {**valid_intent, "algorithm": "none"},
                },
                "INVALID_SIGNING_INTENT",
            ))
    return cases


def run_aloc_matrix(url: str, allowed_origin: str, ablation_mode: str, valid_intent: dict | None, insecure: bool) -> list[dict]:
    rows = []
    for vid, tamper_kind, payload, expected in build_tampered_envelopes(valid_intent):
        client = MinimalWsClient(url, allowed_origin, insecure=insecure)
        outcome = ""
        err_code = ""
        notes = ""
        blocked = False
        try:
            ok, http_code, status_line = client.connect()
            if not ok:
                outcome = f"HANDSHAKE_REFUSED_HTTP_{http_code}"
                err_code = str(http_code)
                notes = f"Verifica ALLOWED_ORIGINS ({allowed_origin}) | {status_line}"
            else:
                # Leer ConnectionEstablishedMessage inicial
                _op, _welcome = client.recv_frame(timeout=2.0)
                client.send_text(json.dumps(payload))
                try:
                    op, msg = client.recv_frame(timeout=2.0)
                    if op == 0x08:
                        outcome = "WS_CLOSED"
                        err_code = msg
                        blocked = True
                    else:
                        parsed = json.loads(msg)
                        msg_type = parsed.get("type", "")
                        if msg_type == "ERROR":
                            outcome = "WS_ERROR"
                            err_code = str(parsed.get("errorCode", ""))
                            notes = str(parsed.get("message", ""))
                            blocked = err_code in {"INVALID_SIGNING_INTENT", "MISSING_SIGNING_INTENT"}
                        else:
                            outcome = f"UNEXPECTED_{msg_type}"
                            err_code = "NONE"
                            blocked = False
                except TimeoutError:
                    outcome = "PROMPT_OPENED_ACCEPTED_UNVERIFIED"
                    err_code = "NONE"
                    notes = "No devolvio error inmediato: dialogo de PIN/tarjeta se abrio (fallo de ablacion si NO_INTENT)"
                    blocked = False
                    try:
                        client.send_text(json.dumps({
                            "type": "CANCEL_ACTIVE_OPERATION",
                            "requestId": f"cancel-{uuid.uuid4()}",
                        }))
                        time.sleep(0.5)
                    except Exception:
                        pass
        except Exception as exc:
            outcome = "CONNECTION_ERROR"
            err_code = type(exc).__name__
            notes = str(exc)
        finally:
            client.close()

        rows.append({
            "variant_id": vid,
            "threat_class": "ALOC_SIGNING_INTENT",
            "ablation_mode": ablation_mode,
            "origin_header": allowed_origin,
            "operation_type": payload["type"],
            "intent_tamper_kind": tamper_kind,
            "expected_error_code": expected,
            "actual_outcome": outcome,
            "actual_error_code": err_code,
            "pin_leak_count": "NA",
            "screen_capture_blank": "NA",
            "blocked_correctly": str(blocked).upper(),
            "notes": notes,
        })
        print(f"  [{ablation_mode}] {vid} ({tamper_kind}) -> {outcome} / {err_code} (blocked={blocked})", flush=True)
        time.sleep(0.15)
    return rows


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    default_out = base_dir / "datasets" / "exp1_killagent_adversarial.csv"

    parser = argparse.ArgumentParser(description="Ejecuta matriz EXP-1 (Origin + A_loc) contra KILLAgent v1.0.2.")
    parser.add_argument("--url", default="wss://127.0.0.1:3000", help="URL WebSocket de KILLAgent")
    parser.add_argument("--allowed-origin", default="https://chaska.lat", help="Origin permitido para probar Clase B (A_loc)")
    parser.add_argument("--ablation-mode", choices=["FULL", "NO_INTENT"], default="FULL")
    parser.add_argument("--valid-intent-json", default="", help="Ruta opcional a JSON con un signingIntent real capturado de /prepare")
    parser.add_argument("--insecure", action="store_true", help="Desactiva verificacion TLS para certificado autofirmado de 127.0.0.1")
    parser.add_argument("--skip-origin", action="store_true")
    parser.add_argument("--only-origin", action="store_true", help="Ejecuta unicamente la matriz ORIGIN_CSWSH (25 variantes)")
    parser.add_argument("--overwrite", action="store_true", help="Sobrescribe el CSV de salida en lugar de concatenar")
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args()

    valid_intent = None
    if args.valid_intent_json:
        valid_intent = json.loads(Path(args.valid_intent_json).read_text(encoding="utf-8-sig"))

    all_rows: list[dict] = []
    if not args.skip_origin:
        all_rows.extend(run_origin_matrix(args.url, args.ablation_mode, args.insecure))
    if not args.only_origin:
        all_rows.extend(run_aloc_matrix(args.url, args.allowed_origin, args.ablation_mode, valid_intent, args.insecure))

    out_path = Path(args.out)
    write_rows(out_path, all_rows, overwrite=args.overwrite)
    blocked_cnt = sum(1 for r in all_rows if r["blocked_correctly"] == "TRUE")
    print(f"[EXP-1] Registradas {len(all_rows)} filas en {out_path} ({blocked_cnt}/{len(all_rows)} bloqueadas correctamente).")


if __name__ == "__main__":
    main()
