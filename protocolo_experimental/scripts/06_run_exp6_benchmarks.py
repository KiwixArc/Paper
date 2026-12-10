#!/usr/bin/env python3
"""
06_run_exp6_benchmarks.py
Ejecuta benchmarks multi-iteracion con calentamiento (Georges et al. / Kalibera & Jones)
sobre endpoints reales de Chaska (carga PDF por estrato 0.1..50 MB, viewer-summary,
verificacion de cadena de auditoria, concurrencia HTTP n>=20 y diagnostico Tunnel vs Compute
con Server-Timing) en datasets/exp6_jvm_e2e_benchmarks.csv / datasets/exp6_tunnel_vs_compute_diag.csv.
"""

import argparse
import base64
import concurrent.futures
import csv
import importlib.util
import json
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path


def load_multipart_helper():
    script_dir = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("exp3_mod", script_dir / "03_run_exp3_pdf_forgery.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.encode_multipart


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


def make_sized_pdf(target_path: Path, size_mb: float) -> Path:
    if target_path.exists():
        return target_path
    target_bytes = int(size_mb * 1024 * 1024)
    header = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Length 44 >> stream\nBT /F1 12 Tf 72 720 Td (Chasca Benchmark) Tj ET\nendstream endobj\n"
    )
    trailer = (
        b"xref\n0 5\n0000000000 65535 f \n0000000009 00000 n \n"
        b"0000000058 00000 n \n0000000115 00000 n \n0000000198 00000 n \n"
        b"trailer << /Size 5 /Root 1 0 R >>\nstartxref\n300\n%%EOF\n"
    )
    pad_needed = max(0, target_bytes - len(header) - len(trailer))
    padding = (b"% " + b"A" * 78 + b"\n") * (pad_needed // 81 + 1)
    content = header + padding[:pad_needed] + trailer
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_bytes(content)
    return target_path


def http_timed_json(url: str, jwt: str = "", method: str = "GET", body: bytes | None = None, content_type: str | None = None) -> tuple[float, dict, dict[str, float]]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ChaskaBench/1.0",
    }
    if jwt:
        headers["Authorization"] = f"Bearer {jwt}"
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    t0 = time.perf_counter_ns()
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        st = parse_server_timing(resp.headers.get("Server-Timing"))
    dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    return dt_ms, data, st


def extract_hardware_session_id(jwt: str) -> str | None:
    if not jwt:
        return None
    try:
        parts = jwt.split(".")
        if len(parts) < 2:
            return None
        b64 = parts[1] + ("=" * ((4 - len(parts[1]) % 4) % 4))
        payload = json.loads(base64.urlsafe_b64decode(b64).decode("utf-8"))
        sid = payload.get("hardwareSessionId")
        return str(sid) if sid else None
    except Exception:
        return None


def start_heartbeat_thread(
    api_base: str, jwt: str, interval_s: float = 20.0
) -> tuple[threading.Event, threading.Thread | None]:
    stop_event = threading.Event()
    sid = extract_hardware_session_id(jwt)
    if not sid:
        return stop_event, None

    url = f"{api_base}/api/v1/hardware-token-sessions/{sid}"
    headers = {
        "Authorization": f"Bearer {jwt}",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ChaskaBench/1.0",
    }

    def _loop() -> None:
        while not stop_event.is_set():
            try:
                req = urllib.request.Request(url, data=b"", headers=headers, method="PATCH")
                with urllib.request.urlopen(req, timeout=15) as _resp:
                    pass
            except Exception as exc:
                print(f"[HB WARN] {exc}", flush=True)
            if stop_event.wait(interval_s):
                break

    thread = threading.Thread(target=_loop, daemon=True)
    thread.start()
    return stop_event, thread


def is_valid_uuid(val: str) -> bool:
    try:
        uuid.UUID(val.strip())
        return True
    except Exception:
        return False


def resolve_open_expedient_id(api_base: str, jwt: str) -> str:
    _, data, _ = http_timed_json(f"{api_base}/api/v1/expedients", jwt)
    if not isinstance(data, list) or not data:
        raise SystemExit("No se encontraron expedientes visibles en /api/v1/expedients; pasa --expedient-id <UUID>.")
    for item in data:
        if str(item.get("status", "")).upper() == "OPEN":
            eid = item.get("expedientId") or item.get("id")
            if eid:
                return str(eid)
    eid = data[0].get("expedientId") or data[0].get("id")
    if not eid:
        raise SystemExit("No se encontro expedientId en /api/v1/expedients.")
    return str(eid)


def resolve_or_create_1mb_version_id(api_base: str, jwt: str, base_dir: Path) -> str:
    _, docs, _ = http_timed_json(f"{api_base}/api/v1/documents", jwt)
    if isinstance(docs, list):
        for d in docs:
            code = str(d.get("documentCode", ""))
            if code.startswith("B-10-") and d.get("latestVersionId"):
                return str(d["latestVersionId"])
        for d in docs:
            meta = d.get("metadata") or {}
            sz = meta.get("fileSizeBytes") or 0
            if 800_000 <= int(sz) <= 1_500_000 and d.get("latestVersionId"):
                return str(d["latestVersionId"])
    exp_id = resolve_open_expedient_id(api_base, jwt)
    encode_multipart = load_multipart_helper()
    pdf_file = make_sized_pdf(base_dir / "datasets" / "bench_pdfs" / "bench_1.0mb.pdf", 1.0)
    body, ctype = encode_multipart(
        {"expedientId": exp_id, "title": "Bench_1.0MB_Auto", "documentCode": f"B-10-AUTO-{uuid.uuid4().hex[:5].upper()}"},
        "file",
        pdf_file,
    )
    _, doc_res, _ = http_timed_json(f"{api_base}/api/v1/documents", jwt, method="POST", body=body, content_type=ctype)
    return str(doc_res["latestVersionId"])


def append_rows(out_path: Path, rows: list[dict]) -> None:
    fieldnames = [
        "run_id", "system_variant", "benchmark_block", "jvm_invocation", "iteration_idx",
        "is_warmup", "doc_size_mb", "audit_chain_rows", "anchor_interval_n", "concurrency_vus",
        "t_prepare_ms", "t_ws_roundtrip_ms", "t_chip_rsa_ms", "t_ocsp_crl_ms",
        "t_tsa_rfc3161_ms", "t_dss_embed_ms", "t_forensic_ms", "t_minio_worm_ms",
        "t_audit_hmac_ms", "t_verify_chain_ms", "t_total_e2e_ms", "throughput_ops_s", "notes",
    ]
    write_header = not out_path.exists() or out_path.stat().st_size == 0
    with out_path.open("a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if write_header:
            writer.writeheader()
        writer.writerows(rows)


def run_tunnel_health_diag(api_base: str, vus_list: list[int], total_reqs: int, env_label: str, out_diag: Path) -> None:
    target = f"{api_base.rstrip('/')}/api/v1/health"
    diag_rows: list[dict] = []
    # Calentamiento ligero
    for _ in range(5):
        http_timed_json(target)

    for vus in vus_list:
        n_reqs = max(total_reqs, vus * 4)

        def worker(_i: int) -> float:
            dt, _, _ = http_timed_json(target)
            return dt

        t0 = time.perf_counter_ns()
        with concurrent.futures.ThreadPoolExecutor(max_workers=vus) as pool:
            lats = list(pool.map(worker, range(n_reqs)))
        wall_s = (time.perf_counter_ns() - t0) / 1_000_000_000.0
        ops_s = len(lats) / wall_s if wall_s > 0 else 0.0
        lats_sorted = sorted(lats)
        p50 = lats_sorted[len(lats_sorted) // 2]
        p95 = lats_sorted[min(len(lats_sorted) - 1, int(0.95 * len(lats_sorted)))]
        for idx, lat in enumerate(lats, start=1):
            diag_rows.append({
                "environment": env_label,
                "endpoint": "/api/v1/health",
                "concurrency_vus": vus,
                "req_idx": idx,
                "n_reqs": len(lats),
                "latency_ms": f"{lat:.3f}",
                "throughput_ops_s": f"{ops_s:.2f}",
                "wall_s": f"{wall_s:.3f}",
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            })
        print(f"[EXP-6 DIAG] {env_label} GET /health ({vus} VUs, n={n_reqs}): p50={p50:.1f} ms, p95={p95:.1f} ms, throughput={ops_s:.2f} req/s")

    write_header = not out_diag.exists() or out_diag.stat().st_size == 0
    out_diag.parent.mkdir(parents=True, exist_ok=True)
    with out_diag.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(diag_rows[0].keys()))
        if write_header:
            w.writeheader()
        w.writerows(diag_rows)


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    default_out = base_dir / "datasets" / "exp6_jvm_e2e_benchmarks.csv"
    default_diag = base_dir / "datasets" / "exp6_tunnel_vs_compute_diag.csv"

    parser = argparse.ArgumentParser(description="Benchmarks multi-JVM de servidor Chaska (EXP-6).")
    parser.add_argument("--mode", required=True, choices=["UPLOAD_VIEWER_SCALING", "AUDIT_VERIFY_SCALING", "CONCURRENCY_READ", "TUNNEL_HEALTH_DIAG"])
    parser.add_argument("--api-base", required=True)
    parser.add_argument("--jwt", default="")
    parser.add_argument("--system-variant", default="CHASCA", choices=["CHASCA", "B_LOC", "B0"])
    parser.add_argument("--jvm-invocation", type=int, default=1)
    parser.add_argument("--warmup", type=int, default=15)
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--anchor-interval-n", type=int, default=100)
    parser.add_argument("--expedient-id", default="", help="Requerido para UPLOAD_VIEWER_SCALING")
    parser.add_argument("--sizes", default="0.1,1,5,20,50", help="Estratos en MB separados por coma")
    parser.add_argument("--version-id", default="", help="Requerido para CONCURRENCY_READ")
    parser.add_argument("--vus", type=int, default=10)
    parser.add_argument("--diag-vus", default="1,10,25", help="VUs para TUNNEL_HEALTH_DIAG")
    parser.add_argument("--env-label", default="VPS_PREDEPLOY", help="Etiqueta para TUNNEL_HEALTH_DIAG")
    parser.add_argument("--out", default=str(default_out))
    parser.add_argument("--diag-out", default=str(default_diag))
    args = parser.parse_args()

    api_base = args.api_base.rstrip("/")
    if args.mode == "TUNNEL_HEALTH_DIAG":
        vus_list = [int(x.strip()) for x in args.diag_vus.split(",") if x.strip()]
        run_tunnel_health_diag(api_base, vus_list, args.runs, args.env_label, Path(args.diag_out))
        return

    if not args.jwt:
        raise SystemExit(f"--jwt es obligatorio para --mode {args.mode}")

    out_path = Path(args.out)
    rows: list[dict] = []
    total_written = 0
    stop_hb, _hb_thread = start_heartbeat_thread(api_base, args.jwt, interval_s=20.0)

    try:
        if args.mode == "UPLOAD_VIEWER_SCALING":
            exp_id = args.expedient_id.strip()
            if not is_valid_uuid(exp_id):
                exp_id = resolve_open_expedient_id(api_base, args.jwt)
                print(f"[EXP-6] --expedient-id autodetectado: {exp_id}", flush=True)
            encode_multipart = load_multipart_helper()
            pdf_cache_dir = base_dir / "datasets" / "bench_pdfs"
            for s in [float(x.strip()) for x in args.sizes.split(",") if x.strip()]:
                size_rows: list[dict] = []
                pdf_file = make_sized_pdf(pdf_cache_dir / f"bench_{s}mb.pdf", s)
                total_iters = args.warmup + args.runs
                for idx in range(1, total_iters + 1):
                    is_warmup = idx <= args.warmup
                    body, ctype = encode_multipart(
                        {
                            "expedientId": exp_id,
                            "title": f"Bench_{s}MB_{args.jvm_invocation}_{idx}",
                            "documentCode": f"B-{int(s*10)}-{args.jvm_invocation}-{idx}-{uuid.uuid4().hex[:5].upper()}",
                        },
                        "file",
                        pdf_file,
                    )
                    t_up_ms, doc_res, up_st = http_timed_json(f"{api_base}/api/v1/documents", args.jwt, method="POST", body=body, content_type=ctype)
                    vid = doc_res["latestVersionId"]
                    t_view_ms, _view, view_st = http_timed_json(f"{api_base}/api/v1/document-versions/{vid}/viewer-summary", args.jwt)
                    st_note = (
                        f"up[pdf={up_st.get('pdfbox_inspect',0):.1f},worm={up_st.get('worm_put',0):.1f},for={up_st.get('ingest_forensic',0):.1f}] "
                        f"view[slot={view_st.get('slot_scan',0):.1f},s3int={view_st.get('s3_integrity',0):.1f},for={view_st.get('forensic_parse',0):.1f}]"
                    )
                    size_rows.append({
                        "run_id": f"EXP6-U-{args.jvm_invocation}-{s}-{idx}",
                        "system_variant": args.system_variant,
                        "benchmark_block": "UPLOAD_VIEWER_SCALING",
                        "jvm_invocation": args.jvm_invocation,
                        "iteration_idx": idx,
                        "is_warmup": str(is_warmup).upper(),
                        "doc_size_mb": s,
                        "audit_chain_rows": "NA",
                        "anchor_interval_n": args.anchor_interval_n,
                        "concurrency_vus": 1,
                        "t_prepare_ms": "NA",
                        "t_ws_roundtrip_ms": "NA",
                        "t_chip_rsa_ms": "NA",
                        "t_ocsp_crl_ms": "NA",
                        "t_tsa_rfc3161_ms": "NA",
                        "t_dss_embed_ms": "NA",
                        "t_forensic_ms": f"{t_view_ms:.3f}",
                        "t_minio_worm_ms": f"{t_up_ms:.3f}",
                        "t_audit_hmac_ms": "NA",
                        "t_verify_chain_ms": "NA",
                        "t_total_e2e_ms": f"{(t_up_ms + t_view_ms):.3f}",
                        "throughput_ops_s": "NA",
                        "notes": st_note,
                    })
                append_rows(out_path, size_rows)
                total_written += len(size_rows)
                print(f"[EXP-6] Estrato {s}MB completado ({len(size_rows)} filas guardadas en {out_path}).", flush=True)
        elif args.mode == "AUDIT_VERIFY_SCALING":
            for idx in range(1, args.warmup + args.runs + 1):
                t_ver_ms, report, _ = http_timed_json(f"{api_base}/api/v1/audit-logs/verifications", args.jwt, method="POST", body=b"")
                rows.append({
                    "run_id": f"EXP6-A-{args.jvm_invocation}-{idx}",
                    "system_variant": args.system_variant,
                    "benchmark_block": "AUDIT_VERIFY_SCALING",
                    "jvm_invocation": args.jvm_invocation,
                    "iteration_idx": idx,
                    "is_warmup": str(idx <= args.warmup).upper(),
                    "doc_size_mb": 0,
                    "audit_chain_rows": report.get("totalRecordsChecked", 0),
                    "anchor_interval_n": args.anchor_interval_n,
                    "concurrency_vus": 1,
                    "t_prepare_ms": "NA",
                    "t_ws_roundtrip_ms": "NA",
                    "t_chip_rsa_ms": "NA",
                    "t_ocsp_crl_ms": "NA",
                    "t_tsa_rfc3161_ms": "NA",
                    "t_dss_embed_ms": "NA",
                    "t_forensic_ms": "NA",
                    "t_minio_worm_ms": "NA",
                    "t_audit_hmac_ms": "NA",
                    "t_verify_chain_ms": f"{t_ver_ms:.3f}",
                    "t_total_e2e_ms": f"{t_ver_ms:.3f}",
                    "throughput_ops_s": "NA",
                    "notes": f"isTampered={report.get('isTampered')}",
                })
        else:  # CONCURRENCY_READ (garantiza n >= 20 incluso cuando vus == 1)
            ver_id = args.version_id.strip()
            if not is_valid_uuid(ver_id):
                ver_id = resolve_or_create_1mb_version_id(api_base, args.jwt, base_dir)
                print(f"[EXP-6] --version-id autodetectado (doc 1 MB): {ver_id}", flush=True)
            target = f"{api_base}/api/v1/document-versions/{ver_id}/viewer-summary"
            total_reqs = max(20, args.runs * args.vus)

            def worker(i: int) -> tuple[float, dict[str, float]]:
                dt, _, st = http_timed_json(target, args.jwt)
                return dt, st

            t_wall_0 = time.perf_counter_ns()
            results: list[tuple[float, dict[str, float]]] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.vus) as pool:
                futs = [pool.submit(worker, i) for i in range(total_reqs)]
                for fut in concurrent.futures.as_completed(futs):
                    results.append(fut.result())
            wall_s = (time.perf_counter_ns() - t_wall_0) / 1_000_000_000.0
            ops_s = len(results) / wall_s if wall_s > 0 else 0.0
            for idx, (lat, st) in enumerate(results, start=1):
                st_str = f"slot={st.get('slot_scan',0):.1f};s3int={st.get('s3_integrity',0):.1f};for={st.get('forensic_parse',0):.1f}" if st else "no_st"
                rows.append({
                    "run_id": f"EXP6-C-{args.vus}-{idx}",
                    "system_variant": args.system_variant,
                    "benchmark_block": "CONCURRENCY_READ",
                    "jvm_invocation": args.jvm_invocation,
                    "iteration_idx": idx,
                    "is_warmup": "FALSE",
                    "doc_size_mb": 1,
                    "audit_chain_rows": "NA",
                    "anchor_interval_n": args.anchor_interval_n,
                    "concurrency_vus": args.vus,
                    "t_prepare_ms": "NA",
                    "t_ws_roundtrip_ms": "NA",
                    "t_chip_rsa_ms": "NA",
                    "t_ocsp_crl_ms": "NA",
                    "t_tsa_rfc3161_ms": "NA",
                    "t_dss_embed_ms": "NA",
                    "t_forensic_ms": f"{lat:.3f}",
                    "t_minio_worm_ms": "NA",
                    "t_audit_hmac_ms": "NA",
                    "t_verify_chain_ms": "NA",
                    "t_total_e2e_ms": f"{lat:.3f}",
                    "throughput_ops_s": f"{ops_s:.2f}",
                    "notes": f"wall_s={wall_s:.2f}; {st_str}",
                })

        if rows:
            append_rows(out_path, rows)
            total_written += len(rows)
        print(f"[EXP-6] Registradas {total_written} filas en {out_path}.")
    finally:
        stop_hb.set()


if __name__ == "__main__":
    main()
