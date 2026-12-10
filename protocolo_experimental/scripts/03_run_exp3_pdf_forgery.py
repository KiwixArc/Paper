#!/usr/bin/env python3
"""
03_run_exp3_pdf_forgery.py
Sube PDFs de un corpus (adversariales A1-A3, rasterizados, Shadow, DocMDP y controles benignos)
a POST /api/v1/documents y consulta GET /api/v1/document-versions/{versionId}/viewer-summary
para poblar datasets/exp3_pdf_forgery_corpus.csv sin dependencias externas.
"""

import argparse
import csv
import json
import mimetypes
import uuid
import urllib.error
import urllib.request
from pathlib import Path


def encode_multipart(fields: dict[str, str], file_field: str, file_path: Path) -> tuple[bytes, str]:
    boundary = f"----ChascaBoundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode("utf-8")
        )
    mime = mimetypes.guess_type(file_path.name)[0] or "application/pdf"
    file_bytes = file_path.read_bytes()
    chunks.append(
        (
            f"--{boundary}\r\n"
            f"Content-Disposition: form-data; name=\"{file_field}\"; filename=\"{file_path.name}\"\r\n"
            f"Content-Type: {mime}\r\n\r\n"
        ).encode("utf-8")
        + file_bytes
        + f"\r\n--{boundary}--\r\n".encode("utf-8")
    )
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def http_json(url: str, jwt: str, method: str = "GET", body: bytes | None = None, content_type: str | None = None) -> dict:
    headers = {"Authorization": f"Bearer {jwt}", "Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    default_out = base_dir / "datasets" / "exp3_pdf_forgery_corpus.csv"

    parser = argparse.ArgumentParser(description="Evalua corpus PDF en ingesta y viewer-summary (EXP-3).")
    parser.add_argument("--api-base", required=True, help="Ej. https://api.chaska.lat o http://localhost:8080")
    parser.add_argument("--jwt", required=True, help="Bearer JWT con permisos documents:create")
    parser.add_argument("--expedient-id", required=True, help="UUID del expediente abierto destino")
    parser.add_argument("--corpus-manifest", required=True, help="JSON lista [{sample_id,file_path,vector_family,attack_subtype,is_malicious}]")
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args()

    manifest_path = Path(args.corpus_manifest)
    items = json.loads(manifest_path.read_text(encoding="utf-8"))
    api_base = args.api_base.rstrip("/")
    out_path = Path(args.out)

    fieldnames = [
        "sample_id", "vector_family", "attack_subtype", "is_malicious",
        "signed_prior_count", "chasca_detected", "chasca_warning_codes",
        "chasca_severity", "acrobat_alerted", "browser_viewer_alerted",
        "execution_phase", "notes",
    ]
    write_header = not out_path.exists() or out_path.stat().st_size == 0

    with out_path.open("a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if write_header:
            writer.writeheader()

        for item in items:
            pdf_path = Path(item["file_path"])
            if not pdf_path.is_absolute():
                pdf_path = manifest_path.parent / pdf_path
            sample_id = item["sample_id"]
            try:
                body, ctype = encode_multipart(
                    {
                        "expedientId": args.expedient_id,
                        "title": f"EXP3_{sample_id}",
                        "documentCode": f"EXP3-{sample_id}-{uuid.uuid4().hex[:6].upper()}",
                    },
                    "file",
                    pdf_path,
                )
                doc_res = http_json(f"{api_base}/api/v1/documents", args.jwt, method="POST", body=body, content_type=ctype)
                version_id = doc_res["latestVersionId"]
                summary = http_json(f"{api_base}/api/v1/document-versions/{version_id}/viewer-summary", args.jwt)

                warnings = summary.get("visualForgeryWarnings", []) or []
                embedded = summary.get("embeddedSignatures", []) or []
                codes = ";".join(str(w.get("vectorCode", "")) for w in warnings) if warnings else "NONE"
                severities = {str(w.get("severity", "")) for w in warnings}
                top_sev = "CRITICAL" if "CRITICAL" in severities else ("HIGH" if "HIGH" in severities else "NONE")

                writer.writerow({
                    "sample_id": sample_id,
                    "vector_family": item["vector_family"],
                    "attack_subtype": item.get("attack_subtype", ""),
                    "is_malicious": str(bool(item["is_malicious"])).upper(),
                    "signed_prior_count": len(embedded),
                    "chasca_detected": str(len(warnings) > 0).upper(),
                    "chasca_warning_codes": codes,
                    "chasca_severity": top_sev,
                    "acrobat_alerted": "PENDING_MANUAL",
                    "browser_viewer_alerted": "PENDING_MANUAL",
                    "execution_phase": "INGESTION_AND_VIEWER",
                    "notes": f"docId={doc_res.get('documentId')};versionId={version_id}",
                })
                print(f"[EXP-3] {sample_id}: detected={len(warnings) > 0} warnings={codes}")
            except urllib.error.HTTPError as e:
                err_body = e.read().decode("utf-8", errors="replace")
                print(f"[WARN] {sample_id} HTTP {e.code}: {err_body[:160]}")
                writer.writerow({
                    "sample_id": sample_id,
                    "vector_family": item["vector_family"],
                    "attack_subtype": item.get("attack_subtype", ""),
                    "is_malicious": str(bool(item["is_malicious"])).upper(),
                    "signed_prior_count": "ERR",
                    "chasca_detected": "ERR",
                    "chasca_warning_codes": f"HTTP_{e.code}",
                    "chasca_severity": "ERR",
                    "acrobat_alerted": "PENDING_MANUAL",
                    "browser_viewer_alerted": "PENDING_MANUAL",
                    "execution_phase": "INGESTION_AND_VIEWER",
                    "notes": err_body[:180],
                })


if __name__ == "__main__":
    main()
