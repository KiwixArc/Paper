#!/usr/bin/env python3
"""
04_e2e_sign_and_benchmark.py
Orquestador semi-automatizado E2E para EXP-4 (15 ceremonias completas PAdES-BASELINE-LT
con DNIe 3.0 real + desglose en 5 fases por Server-Timing y chipRsaSignMs + validacion EU DSS v6)
y captura emparejada para EXP-6.

Invariante de seguridad:
  - El PIN del DNIe 3.0 NUNCA entra en consola, CLI ni HTTP; se captura unicamente
    mediante clic humano en AntiKeyloggerKeypadDialog de KILLAgent (wss://127.0.0.1:3000).
"""

import argparse
import base64
import csv
import importlib.util
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

LOG_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\s")
CHIP_METRIC_RE = re.compile(r"pkcs11SessionMs=([0-9.]+),\s*chipRsaSignMs=([0-9.]+)")


def load_helpers():
    script_dir = Path(__file__).resolve().parent

    spec1 = importlib.util.spec_from_file_location("exp1_mod", script_dir / "01_run_exp1_killagent.py")
    assert spec1 and spec1.loader
    m1 = importlib.util.module_from_spec(spec1)
    spec1.loader.exec_module(m1)

    spec3 = importlib.util.spec_from_file_location("exp3_mod", script_dir / "03_run_exp3_pdf_forgery.py")
    assert spec3 and spec3.loader
    m3 = importlib.util.module_from_spec(spec3)
    spec3.loader.exec_module(m3)

    spec4 = importlib.util.spec_from_file_location("exp4_mod", script_dir / "04_run_exp4_pades_validation.py")
    assert spec4 and spec4.loader
    m4 = importlib.util.module_from_spec(spec4)
    spec4.loader.exec_module(m4)

    return m1.MinimalWsClient, m3.encode_multipart, m4.call_eu_dss, m4.parse_eu_dss_report, m4.inspect_pdf_dss_counts


def parse_server_timing(header_val: str | None) -> dict[str, float]:
    out: dict[str, float] = {}
    if not header_val:
        return out
    for part in header_val.split(","):
        segs = [s.strip() for s in part.split(";") if s.strip()]
        if not segs:
            continue
        name = segs[0]
        for s in segs[1:]:
            if s.startswith("dur="):
                try:
                    out[name] = float(s[4:])
                except ValueError:
                    pass
    return out


def make_valid_sized_pdf(target_path: Path, size_mb: float, label: str = "Chasca EXP-4 E2E") -> Path:
    """Construye un PDF 1.4 valido con tabla xref exacta al byte y tamano objetivo."""
    target_bytes = int(round(size_mb * 1024 * 1024))
    stream_text = f"BT /F1 12 Tf 42 760 Td ({label} - {size_mb:g} MB) Tj ET\n".encode("latin1")
    objs: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_text)} >>\nstream\n".encode("ascii")
            + stream_text
            + b"endstream\nendobj\n"
        ),
    ]

    if size_mb > 0.01:
        header_len = len(b"%PDF-1.4\n") + sum(len(o) for o in objs)
        approx_overhead = 280
        pad_needed = max(0, target_bytes - header_len - approx_overhead)
        if pad_needed > 0:
            line = b"% " + (b"0123456789ABCDEF" * 4) + b"\n"
            pad_data = (line * (pad_needed // len(line) + 1))[:pad_needed]
            pad_obj = (
                f"6 0 obj\n<< /Length {len(pad_data)} >>\nstream\n".encode("ascii")
                + pad_data
                + b"\nendstream\nendobj\n"
            )
            objs.append(pad_obj)

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_offset = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )

    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_bytes(bytes(buf))
    return target_path


def http_timed_req(
    url: str,
    jwt: str,
    method: str = "GET",
    body: bytes | None = None,
    content_type: str | None = None,
    parse_json: bool = True,
) -> tuple[float, object, dict[str, float]]:
    headers = {
        "Authorization": f"Bearer {jwt}",
        "Accept": "application/json" if parse_json else "*/*",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ChaskaBench/1.0",
    }
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    t0 = time.perf_counter_ns()
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read()
            st_header = resp.headers.get("Server-Timing")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} en {method} {url}: {err_body}") from exc
    dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    timings = parse_server_timing(st_header)
    if parse_json:
        return dt_ms, json.loads(raw.decode("utf-8")), timings
    return dt_ms, raw, timings


def resolve_open_expedient_id(api_base: str, jwt: str) -> str:
    _, data, _ = http_timed_req(f"{api_base}/api/v1/expedients", jwt)
    if not isinstance(data, list) or not data:
        raise RuntimeError("No hay expedientes visibles en /api/v1/expedients; crea uno o pasa --expedient-id.")
    for item in data:
        if str(item.get("status", "")).upper() == "OPEN":
            eid = item.get("expedientId") or item.get("id")
            if eid:
                return str(eid)
    first_id = data[0].get("expedientId") or data[0].get("id")
    if not first_id:
        raise RuntimeError("No se encontro expedientId/id en /api/v1/expedients.")
    return str(first_id)


def ws_recv_until(ws, expected_types: set[str], timeout: float = 90.0) -> dict:
    deadline = time.perf_counter() + timeout
    while True:
        rem = deadline - time.perf_counter()
        if rem <= 0:
            raise TimeoutError(f"Timeout esperando respuesta {expected_types} en KILLAgent")
        op, msg = ws.recv_frame(timeout=rem)
        if op in (0x09, 0x0A):
            continue
        if op == 0x08:
            raise RuntimeError(f"KILLAgent cerro el WebSocket ({msg})")
        if op == 0x01:
            parsed = json.loads(msg)
            mtype = parsed.get("type", "")
            if mtype == "ERROR":
                raise RuntimeError(f"KILLAgent ERROR [{parsed.get('errorCode')}]: {parsed.get('message')}")
            if mtype in expected_types:
                return parsed


def decode_jwt_claim(jwt: str, claim: str) -> str:
    try:
        parts = jwt.split(".")
        if len(parts) < 2:
            return ""
        b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(b64).decode("utf-8"))
        return str(claims.get(claim) or "")
    except Exception:
        return ""


def decode_jwt_hardware_session_id(jwt: str) -> str:
    return decode_jwt_claim(jwt, "hardwareSessionId")


def decode_jwt_user_id(jwt: str) -> str | None:
    val = decode_jwt_claim(jwt, "userId")
    return val if val else None


def refresh_hardware_heartbeat_if_card_present(ws, api_base: str, jwt: str) -> None:
    session_id = decode_jwt_hardware_session_id(jwt)
    if not session_id:
        return
    ws.send_text(json.dumps({"type": "GET_HARDWARE_STATUS", "requestId": f"hb-{uuid.uuid4()}"}))
    st = ws_recv_until(ws, {"HARDWARE_STATUS_RESPONSE"}, timeout=5.0)
    hw = st.get("hardwareStatus") or {}
    if hw.get("cardPresent") is True:
        http_timed_req(f"{api_base}/api/v1/hardware-token-sessions/{session_id}", jwt, method="PATCH")


def measure_chip_metrics_from_log(log_path: Path, offset_before: int, slot_id: str) -> tuple[str, str]:
    """Lee pkcs11SessionMs y chipRsaSignMs exactos emitidos por CryptoService en killagent.log."""
    if not log_path.exists():
        return "NA", "NA"
    with log_path.open("r", encoding="utf-8", errors="replace") as f:
        f.seek(offset_before)
        lines = f.readlines()

    for line in lines:
        if "Document digest signed via physical DNIe" in line and slot_id in line:
            m = CHIP_METRIC_RE.search(line)
            if m:
                return m.group(1), m.group(2)

    t_auth = None
    t_signed = None
    for line in lines:
        if "PKCS#11 session authenticated" in line:
            mt = LOG_TS_RE.match(line)
            if mt:
                t_auth = datetime.strptime(mt.group(1), "%Y-%m-%d %H:%M:%S.%f").timestamp() * 1000.0
        elif "Document digest signed via physical DNIe" in line:
            mt = LOG_TS_RE.match(line)
            if mt:
                t_signed = datetime.strptime(mt.group(1), "%Y-%m-%d %H:%M:%S.%f").timestamp() * 1000.0
    if t_auth is not None and t_signed is not None and t_signed >= t_auth:
        return "NA", f"{(t_signed - t_auth):.3f}"
    return "NA", "NA"


def append_csv_row(path: Path, fieldnames: list[str], row: dict) -> None:
    write_header = not path.exists() or path.stat().st_size == 0
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        if write_header:
            w.writeheader()
        w.writerow(row)
        f.flush()


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    default_log = Path(os.environ.get("LOCALAPPDATA", "")) / "Chaska" / "KILLAgent" / "logs" / "killagent.log"

    parser = argparse.ArgumentParser(description="Orquestador E2E EXP-4 (15 ceremonias + Server-Timing) + EXP-6.")
    parser.add_argument("--api-base", default="http://localhost:8080")
    parser.add_argument("--ws-url", default="wss://127.0.0.1:3000")
    parser.add_argument("--origin", default="http://localhost:5173")
    parser.add_argument("--insecure", action="store_true", help="Acepta TLS autofirmado en 127.0.0.1:3000")
    parser.add_argument("--jwt", default="", help="Bearer JWT de sesion activa en Chaska")
    parser.add_argument("--expedient-id", default="", help="Opcional; autodetecta primer expediente OPEN")
    parser.add_argument("--sizes", default="0.1,1,5,20", help="Estratos PDF en MB separados por coma")
    parser.add_argument("--per-size", type=int, default=8, help="8 por estrato x 4 estratos = n=32 ceremonias (>=30)")
    parser.add_argument("--signatures-per-doc", type=int, default=1, help="1=firma simple, 2=multifirma PAdES-LT")
    parser.add_argument("--jvm-invocation", type=int, default=1, help="1=Local, 2=VPS Predeploy")
    parser.add_argument("--eu-dss-url", default="https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo")
    parser.add_argument("--future-ltv-iso", default="2035-01-01T00:00:00Z")
    parser.add_argument("--skip-eu-dss", action="store_true")
    parser.add_argument("--log-path", default=str(default_log))
    parser.add_argument("--pdf-out-dir", default=str(base_dir / "datasets" / "exp4_signed_pdfs"))
    parser.add_argument("--out-exp4", default=str(base_dir / "datasets" / "exp4_pades_lt_validation.csv"))
    parser.add_argument("--out-breakdown", default=str(base_dir / "datasets" / "exp4_ceremony_latency_breakdown.csv"))
    parser.add_argument("--out-exp6", default=str(base_dir / "datasets" / "exp6_jvm_e2e_benchmarks.csv"))
    args = parser.parse_args()

    jwt = args.jwt.strip() or input("[E2E] Pega tu Bearer JWT activo: ").strip()
    if not jwt:
        raise SystemExit("Se requiere --jwt valido.")

    api_base = args.api_base.rstrip("/")
    exp_id = args.expedient_id.strip() or resolve_open_expedient_id(api_base, jwt)
    env_label = "LOCAL" if ("localhost" in api_base or "127.0.0.1" in api_base) else "VPS_PREDEPLOY"
    print(f"[E2E] API={api_base} ({env_label}) | expedientId={exp_id} | n_total={args.per_size * len(args.sizes.split(','))}")

    MinimalWsClient, encode_multipart, call_eu_dss, parse_eu_dss_report, inspect_pdf_dss_counts = load_helpers()
    ws = MinimalWsClient(args.ws_url, args.origin, insecure=args.insecure)
    ok, http_code, status_line = ws.connect()
    if not ok:
        raise SystemExit(f"WebSocket KILLAgent rechazado: HTTP {http_code} ({status_line})")
    _op, welcome = ws.recv_frame(timeout=3.0)
    print(f"[E2E] Conectado a KILLAgent: {welcome}")

    ws.send_text(json.dumps({"type": "GET_SIGNING_CERTIFICATE", "requestId": f"cert-{uuid.uuid4()}"}))
    cert_resp = ws_recv_until(ws, {"SIGNING_CERTIFICATE_RESPONSE"}, timeout=10.0)
    cached_cert_pem: str | None = cert_resp.get("certificatePem")
    if not cached_cert_pem:
        print("[E2E] Certificado FIR no cacheado aun en KILLAgent; solicitando reauth-challenge Ed25519 para precarga fail-closed...")
        _, reauth_res, _ = http_timed_req(f"{api_base}/api/v1/authentication/reauth-challenges", jwt, method="POST", body=b"", content_type="application/json")
        re_nonce = reauth_res.get("nonce") or reauth_res.get("challenge")
        re_intent = reauth_res.get("signingIntent")
        ws.send_text(json.dumps({
            "type": "SIGN_AUTH_CHALLENGE",
            "requestId": f"pre-{uuid.uuid4()}",
            "nonce": re_nonce,
            "operationTitle": "Precarga Certificado de Firma (FIR)",
            "operationDescription": "Autentique su DNIe 3.0 para precargar el certificado de No Repudio (PAdES-BASELINE-LT).",
            "waitForCard": False,
            "signingIntent": re_intent,
        }))
        _ = ws_recv_until(ws, {"SIGN_AUTH_CHALLENGE_RESPONSE"}, timeout=90.0)
        ws.send_text(json.dumps({"type": "GET_SIGNING_CERTIFICATE", "requestId": f"cert2-{uuid.uuid4()}"}))
        cert_resp2 = ws_recv_until(ws, {"SIGNING_CERTIFICATE_RESPONSE"}, timeout=10.0)
        cached_cert_pem = cert_resp2.get("certificatePem")
    if not cached_cert_pem:
        raise SystemExit("[FAIL-CLOSED] No se pudo precargar el certificado X.509 de No Repudio (FIR); abortando para evitar adbe.pkcs7.detached.")
    print("[E2E] Certificado FIR precargado disponible=SI (modo fail-closed ETSI.CAdES.detached)")

    exp4_fields = [
        "doc_id", "doc_stratum_mb", "signature_count", "has_preloaded_cert",
        "subfilter", "has_rfc3161", "has_dss", "dss_certs_count", "dss_ocsps_count", "dss_crls_count",
        "eu_dss_indication", "eu_dss_sub_indication", "eu_dss_profile",
        "eu_dss_crypto_intact", "eu_dss_crypto_valid", "eu_dss_timestamps", "eu_dss_revocations",
        "future_date_ltv_crypto_valid", "adobe_acrobat_status", "reniec_validator_status", "notes",
    ]
    breakdown_fields = [
        "trial_id", "environment", "doc_id", "version_id", "slot_id", "doc_size_mb",
        "t_total_ceremony_ms", "t_pdfbox_prep_ms", "t_ws_incl_pin_ms", "t_pkcs11_session_ms",
        "t_chip_rsa_sign_ms", "t_ocsp_crl_ms", "t_tsa_rfc3161_ms", "t_cms_build_ms",
        "t_dss_embed_ms", "t_worm_put_ms", "t_cms_dss_worm_ms", "subfilter",
        "has_tsa", "has_dss", "signed_pdf_path", "timestamp_utc", "notes",
    ]
    exp6_fields = [
        "run_id", "system_variant", "benchmark_block", "jvm_invocation", "iteration_idx",
        "is_warmup", "doc_size_mb", "audit_chain_rows", "anchor_interval_n", "concurrency_vus",
        "t_prepare_ms", "t_ws_roundtrip_ms", "t_chip_rsa_ms", "t_ocsp_crl_ms",
        "t_tsa_rfc3161_ms", "t_dss_embed_ms", "t_forensic_ms", "t_minio_worm_ms",
        "t_audit_hmac_ms", "t_verify_chain_ms", "t_total_e2e_ms", "throughput_ops_s", "notes",
    ]

    pdf_cache = base_dir / "datasets" / "bench_pdfs"
    signed_dir = Path(args.pdf_out_dir)
    log_path = Path(args.log_path)
    sizes = [float(x.strip()) for x in args.sizes.split(",") if x.strip()]
    total_runs = len(sizes) * args.per_size
    run_tag = uuid.uuid4().hex[:6].upper()

    stop_hb = threading.Event()
    session_id = decode_jwt_hardware_session_id(jwt)
    assigned_user_id = decode_jwt_user_id(jwt)
    if session_id:
        def _hb_loop() -> None:
            hb_url = f"{api_base}/api/v1/hardware-token-sessions/{session_id}"
            while not stop_hb.wait(20.0):
                try:
                    req = urllib.request.Request(hb_url, data=b"", headers={"Authorization": f"Bearer {jwt}"}, method="PATCH")
                    with urllib.request.urlopen(req, timeout=10):
                        pass
                except Exception:
                    pass
        threading.Thread(target=_hb_loop, daemon=True).start()

    try:
        global_idx = 0
        for size_mb in sizes:
            src_pdf = make_valid_sized_pdf(pdf_cache / f"valid_{size_mb}mb.pdf", size_mb)
            for run_i in range(1, args.per_size + 1):
                global_idx += 1
                refresh_hardware_heartbeat_if_card_present(ws, api_base, jwt)
                doc_code = f"EXP4-{run_tag}-{global_idx:03d}-{int(size_mb * 10):02d}M"
                body, ctype = encode_multipart(
                    {"expedientId": exp_id, "title": f"Exp4_{run_tag}_{size_mb:g}MB_{run_i}", "documentCode": doc_code},
                    "file",
                    src_pdf,
                )
                t_up_ms, doc_res, _ = http_timed_req(f"{api_base}/api/v1/documents", jwt, method="POST", body=body, content_type=ctype)
                doc_id = str(doc_res.get("documentId") or doc_res.get("id"))
                ver_id = str(doc_res["latestVersionId"])
                print(f"\n[{global_idx}/{total_runs}] Documento subido {doc_code} ({size_mb:g} MB) en {t_up_ms:.1f} ms | version={ver_id}")

                has_preloaded = cached_cert_pem is not None

                for s_idx in range(1, args.signatures_per_doc + 1):
                    slot_x = 42.0 if s_idx == 1 else 270.0
                    _, slot_res, _ = http_timed_req(
                        f"{api_base}/api/v1/document-versions/{ver_id}/signature-slots",
                        jwt,
                        method="POST",
                        body=json.dumps({
                            "assignedUserId": assigned_user_id,
                            "signatureRole": "APPROVER",
                            "anchorTag": f"[[SIG:APPROVER:SLOT:{s_idx}]]",
                            "pageNumber": 1,
                            "coordinateX": slot_x,
                            "coordinateY": 650.0,
                            "width": 205.0,
                            "height": 68.0,
                        }).encode("utf-8"),
                        content_type="application/json",
                    )

                    created_slots = slot_res.get("slots") if isinstance(slot_res, dict) else None
                    target_slot_id = str(created_slots[-1]["slotId"]) if created_slots else None
                    prep_payload: dict[str, object] = {"slotId": target_slot_id}
                    if cached_cert_pem:
                        prep_payload["signerCertificatePem"] = cached_cert_pem
                    t_prep_ms, prep_res, prep_st = http_timed_req(
                        f"{api_base}/api/v1/document-versions/{ver_id}/signatures/prepare",
                        jwt,
                        method="POST",
                        body=json.dumps(prep_payload).encode("utf-8"),
                        content_type="application/json",
                    )

                    slot_id = str(prep_res["slotId"])
                    prep_hash = prep_res["preparedDocumentHash"]
                    intent = prep_res["signingIntent"]

                    log_off = log_path.stat().st_size if log_path.exists() else 0
                    print(f"  -> Firma {s_idx}/{args.signatures_per_doc}: ingresa tu PIN en KILLAgent para '{doc_code}'...")
                    t_ws0 = time.perf_counter_ns()
                    ws.send_text(json.dumps({
                        "type": "SIGN_DOCUMENT_DIGEST",
                        "requestId": f"sign-{uuid.uuid4()}",
                        "slotId": slot_id,
                        "documentHash": prep_hash,
                        "documentTitle": f"{doc_code} ({s_idx}/{args.signatures_per_doc})",
                        "signerRole": "APPROVER",
                        "signingIntent": intent,
                    }))
                    sign_resp = ws_recv_until(ws, {"SIGN_DOCUMENT_DIGEST_RESPONSE"}, timeout=90.0)
                    t_ws_ms = (time.perf_counter_ns() - t_ws0) / 1_000_000.0
                    time.sleep(0.08)

                    pkcs11_str, chip_str = measure_chip_metrics_from_log(log_path, log_off, slot_id)

                    p = sign_resp["payload"]
                    if not cached_cert_pem and p.get("clientCertificatePem"):
                        cached_cert_pem = p["clientCertificatePem"]

                    reg_body = json.dumps({
                        "slotId": p["slotId"],
                        "certificateDni": p["certificateDni"],
                        "documentHash": p["documentHash"],
                        "signatureValue": p["signatureValue"],
                        "signerSubjectDn": p["signerSubjectDn"],
                        "certificateSerialNumber": p["certificateSerialNumber"],
                        "clientCertificatePem": p["clientCertificatePem"],
                    }).encode("utf-8")
                    t_reg_ms, _sum_res, reg_st = http_timed_req(
                        f"{api_base}/api/v1/document-versions/{ver_id}/signatures",
                        jwt,
                        method="POST",
                        body=reg_body,
                        content_type="application/json",
                    )

                    t_pdfbox_prep = prep_st.get("pdfbox_prep", t_prep_ms)
                    t_ocsp = reg_st.get("ocsp_crl", 0.0)
                    t_tsa = reg_st.get("tsa_rfc3161", 0.0)
                    t_cms = reg_st.get("cms_build", 0.0)
                    t_dss = reg_st.get("dss_embed", 0.0)
                    t_worm = reg_st.get("worm_put", 0.0)
                    t_cms_dss_worm = t_cms + t_dss + t_worm
                    chip_val = float(chip_str) if chip_str != "NA" else 0.0
                    t_ceremony_no_human = t_prep_ms + chip_val + t_reg_ms

                    print(
                        f"     [OK] pdfbox_prep={t_pdfbox_prep:.1f}ms | chip={chip_str}ms | "
                        f"ocsp={t_ocsp:.1f}ms | tsa={t_tsa:.1f}ms | cms+dss+worm={t_cms_dss_worm:.1f}ms"
                    )

                _, signed_bytes, _ = http_timed_req(
                    f"{api_base}/api/v1/documents/{doc_id}/versions/{ver_id}/content?download=true",
                    jwt,
                    parse_json=False,
                )
                assert isinstance(signed_bytes, (bytes, bytearray))
                raw = bytes(signed_bytes)
                signed_pdf_path = signed_dir / f"{doc_code}.pdf"
                signed_pdf_path.parent.mkdir(parents=True, exist_ok=True)
                signed_pdf_path.write_bytes(raw)

                actual_mb = round(len(raw) / (1024 * 1024), 3)
                has_cades = b"ETSI.CAdES.detached" in raw
                has_tsa = b"1.2.840.113549.1.9.16.2.14" in raw or b"/ETSI.RFC3161" in raw or b"/DocTimeStamp" in raw
                has_dss = b"/DSS" in raw
                sig_count = max(1, raw.count(b"/Type /Sig"))
                dss_counts = inspect_pdf_dss_counts(raw)

                eu_ind, eu_sub, eu_prof = "SKIPPED", "NONE", "PENDING"
                c_intact, c_valid, ts_cnt, rev_cnt, future_crypto = "UNKNOWN", "UNKNOWN", 0, 0, "SKIPPED"
                if not args.skip_eu_dss:
                    try:
                        res_now = call_eu_dss(args.eu_dss_url, raw, "", signed_pdf_path.name)
                        parsed_now = parse_eu_dss_report(res_now)
                        eu_ind = str(parsed_now["indication"])
                        eu_sub = str(parsed_now["sub_indication"])
                        eu_prof = str(parsed_now["signature_format"])
                        c_intact = str(parsed_now["crypto_intact"])
                        c_valid = str(parsed_now["crypto_valid"])
                        ts_cnt = int(parsed_now["found_timestamps"])
                        rev_cnt = int(parsed_now["found_revocations"])
                        if args.future_ltv_iso:
                            res_fut = call_eu_dss(args.eu_dss_url, raw, args.future_ltv_iso, signed_pdf_path.name)
                            parsed_fut = parse_eu_dss_report(res_fut)
                            future_crypto = str(parsed_fut["crypto_valid"])
                    except Exception as exc:
                        eu_ind = f"ERR_EU_DSS ({type(exc).__name__})"

                print(f"  -> {signed_pdf_path.name}: {actual_mb} MB | DSS(C={dss_counts['dss_certs']},O={dss_counts['dss_ocsps']},R={dss_counts['dss_crls']}) | EU_DSS={eu_ind}/{eu_sub} fmt={eu_prof} crypto={c_valid}")

                append_csv_row(Path(args.out_breakdown), breakdown_fields, {
                    "trial_id": f"EXP4-{global_idx:03d}",
                    "environment": env_label,
                    "doc_id": doc_code,
                    "version_id": ver_id,
                    "slot_id": slot_id,
                    "doc_size_mb": size_mb,
                    "t_total_ceremony_ms": f"{t_ceremony_no_human:.3f}",
                    "t_pdfbox_prep_ms": f"{t_pdfbox_prep:.3f}",
                    "t_ws_incl_pin_ms": f"{t_ws_ms:.3f}",
                    "t_pkcs11_session_ms": pkcs11_str,
                    "t_chip_rsa_sign_ms": chip_str,
                    "t_ocsp_crl_ms": f"{t_ocsp:.3f}",
                    "t_tsa_rfc3161_ms": f"{t_tsa:.3f}",
                    "t_cms_build_ms": f"{t_cms:.3f}",
                    "t_dss_embed_ms": f"{t_dss:.3f}",
                    "t_worm_put_ms": f"{t_worm:.3f}",
                    "t_cms_dss_worm_ms": f"{t_cms_dss_worm:.3f}",
                    "subfilter": "ETSI.CAdES.detached" if has_cades else "OTHER",
                    "has_tsa": str(has_tsa).upper(),
                    "has_dss": str(has_dss).upper(),
                    "signed_pdf_path": str(signed_pdf_path),
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "notes": f"prep_http={t_prep_ms:.2f}ms; reg_http={t_reg_ms:.2f}ms; post_viewer={reg_st.get('post_viewer_summary', 0.0):.2f}ms",
                })

                append_csv_row(Path(args.out_exp4), exp4_fields, {
                    "doc_id": doc_code,
                    "doc_stratum_mb": actual_mb,
                    "signature_count": sig_count,
                    "has_preloaded_cert": str(has_preloaded).upper(),
                    "subfilter": "ETSI.CAdES.detached" if has_cades else "OTHER",
                    "has_rfc3161": str(has_tsa).upper(),
                    "has_dss": str(has_dss).upper(),
                    "dss_certs_count": dss_counts["dss_certs"],
                    "dss_ocsps_count": dss_counts["dss_ocsps"],
                    "dss_crls_count": dss_counts["dss_crls"],
                    "eu_dss_indication": eu_ind,
                    "eu_dss_sub_indication": eu_sub,
                    "eu_dss_profile": eu_prof,
                    "eu_dss_crypto_intact": c_intact,
                    "eu_dss_crypto_valid": c_valid,
                    "eu_dss_timestamps": ts_cnt,
                    "eu_dss_revocations": rev_cnt,
                    "future_date_ltv_crypto_valid": future_crypto,
                    "adobe_acrobat_status": "PENDING_MANUAL",
                    "reniec_validator_status": "PENDING_MANUAL",
                    "notes": f"versionId={ver_id}; file={signed_pdf_path.name}",
                })

                if args.signatures_per_doc == 1:
                    append_csv_row(Path(args.out_exp6), exp6_fields, {
                        "run_id": f"EXP6-E2E-{args.jvm_invocation}-{size_mb}-{run_i}",
                        "system_variant": "CHASCA",
                        "benchmark_block": "E2E_TOST",
                        "jvm_invocation": args.jvm_invocation,
                        "iteration_idx": run_i,
                        "is_warmup": "FALSE",
                        "doc_size_mb": size_mb,
                        "audit_chain_rows": "NA",
                        "anchor_interval_n": 100,
                        "concurrency_vus": 1,
                        "t_prepare_ms": f"{t_pdfbox_prep:.3f}",
                        "t_ws_roundtrip_ms": f"{t_ws_ms:.3f}",
                        "t_chip_rsa_ms": chip_str,
                        "t_ocsp_crl_ms": f"{t_ocsp:.3f}",
                        "t_tsa_rfc3161_ms": f"{t_tsa:.3f}",
                        "t_dss_embed_ms": f"{(t_cms + t_dss):.3f}",
                        "t_forensic_ms": f"{reg_st.get('post_viewer_summary', 0.0):.3f}",
                        "t_minio_worm_ms": f"{t_worm:.3f}",
                        "t_audit_hmac_ms": "NA",
                        "t_verify_chain_ms": "NA",
                        "t_total_e2e_ms": f"{t_ceremony_no_human:.3f}",
                        "throughput_ops_s": "NA",
                        "notes": f"doc={doc_code}; pkcs11_ms={pkcs11_str}; upload_ms={t_up_ms:.1f}",
                    })
    finally:
        stop_hb.set()
        ws.close()

    print("\n[E2E] Lote EXP-4 completado.")


if __name__ == "__main__":
    main()
