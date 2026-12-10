#!/usr/bin/env python3
"""
04_run_exp4_pades_validation.py
Valida un directorio de PDFs firmados (PAdES-BASELINE-LT) contra la API REST oficial de EU DSS v6
(https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo) y extrae tanto la indicacion AdES
como la validez criptografica pura + cobertura /DSS (/Certs, /OCSPs, /CRLs) en
datasets/exp4_pades_lt_validation.csv. Incluye modo --interactive-adobe para registrar manualmente
veredictos observados en Adobe Acrobat DC / ReFirma RENIEC sin fabricar valores.
"""

import argparse
import base64
import csv
import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_EU_DSS_URL = "https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo"


def call_eu_dss(eu_dss_url: str, pdf_bytes: bytes, validation_time_iso: str = "", filename: str = "document.pdf") -> dict:
    payload: dict = {
        "signedDocument": {
            "bytes": base64.b64encode(pdf_bytes).decode("ascii"),
            "name": filename,
        }
    }
    if validation_time_iso:
        payload["validationTime"] = validation_time_iso
    req = urllib.request.Request(
        f"{eu_dss_url.rstrip('/')}/services/rest/validation/validateSignature",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=45) as resp:
        return json.loads(resp.read().decode("utf-8"))


def parse_eu_dss_report(res: dict) -> dict[str, object]:
    """Extrae dictamen de EU DSS v6 (SimpleReport + DiagnosticData)."""
    simple = res.get("SimpleReport") or res.get("simpleReport") or {}
    items = (
        simple.get("signatureOrTimestampOrEvidenceRecord")
        or simple.get("signatureOrTimestamp")
        or simple.get("Signature")
        or []
    )
    if isinstance(items, dict):
        items = [items]

    sig_node: dict = {}
    for item in items:
        if isinstance(item, dict) and "Signature" in item and isinstance(item["Signature"], dict):
            sig_node = item["Signature"]
            break
        if isinstance(item, dict) and ("Indication" in item or "indication" in item):
            sig_node = item
            break

    ind = str(sig_node.get("Indication") or sig_node.get("indication") or "UNKNOWN")
    sub = str(sig_node.get("SubIndication") or sig_node.get("subIndication") or "NONE")
    fmt = str(sig_node.get("SignatureFormat") or sig_node.get("signatureFormat") or "PAdES")
    signed_by = str(sig_node.get("SignedBy") or "")
    scope_list = sig_node.get("SignatureScope") or []
    scope_summary = "NONE"
    if isinstance(scope_list, list) and scope_list:
        scope_summary = str(scope_list[0].get("scope") or scope_list[0].get("name") or "UNKNOWN")

    diag = res.get("DiagnosticData") or {}
    diag_sigs = diag.get("Signature") or []
    if isinstance(diag_sigs, dict):
        diag_sigs = [diag_sigs]

    crypto_intact = "UNKNOWN"
    crypto_valid = "UNKNOWN"
    found_ts_count = 0
    found_rev_count = 0
    if diag_sigs:
        ds0 = diag_sigs[0]
        bs = ds0.get("BasicSignature") or {}
        if "SignatureIntact" in bs or "SignatureValid" in bs:
            intact = bool(bs.get("SignatureIntact"))
            valid = bool(bs.get("SignatureValid"))
            crypto_intact = "TRUE" if intact else "FALSE"
            crypto_valid = "TRUE" if (intact and valid) else "FALSE"
        ft = ds0.get("FoundTimestamps") or {}
        ts_items = ft.get("FoundTimestamp") or []
        found_ts_count = len(ts_items) if isinstance(ts_items, list) else 0
        fr = ds0.get("FoundRevocations") or {}
        rev_items = fr.get("RelatedRevocation") or []
        found_rev_count = len(rev_items) if isinstance(rev_items, list) else 0

    certs = diag.get("Certificate") or []
    revs = diag.get("Revocation") or []
    return {
        "indication": ind,
        "sub_indication": sub,
        "signature_format": fmt,
        "signed_by": signed_by,
        "signature_scope": scope_summary,
        "crypto_intact": crypto_intact,
        "crypto_valid": crypto_valid,
        "found_timestamps": found_ts_count,
        "found_revocations": found_rev_count,
        "diag_certs_count": len(certs) if isinstance(certs, list) else 0,
        "diag_revs_count": len(revs) if isinstance(revs, list) else 0,
    }


def inspect_pdf_dss_counts(raw: bytes) -> dict[str, int]:
    """Inspecciona contadores estructurales basicos en el diccionario PDF /DSS."""
    def _count_refs(key: bytes) -> int:
        m = re.search(rb"/" + key + rb"\s*\[(.*?)\]", raw, re.DOTALL)
        if not m:
            return 0
        return len(re.findall(rb"\d+\s+\d+\s+R", m.group(1)))

    return {
        "dss_certs": _count_refs(b"Certs"),
        "dss_ocsps": _count_refs(b"OCSPs"),
        "dss_crls": _count_refs(b"CRLs"),
    }


def interactive_adobe_update(csv_path: Path, pdf_dir: Path) -> None:
    if not csv_path.exists():
        raise SystemExit(f"No existe {csv_path}")
    rows = list(csv.DictReader(csv_path.open("r", encoding="utf-8")))
    fieldnames = list(rows[0].keys()) if rows else []
    if not rows:
        raise SystemExit("CSV EXP-4 vacio.")

    adobe_opts = {
        "1": "GREEN_VALID_SIG",
        "2": "YELLOW_UNKNOWN_ISSUER_CRYPTO_INTACT",
        "3": "RED_INVALID_SIG",
    }
    print("\n=== INSPECCION ADOBE ACROBAT DC (EXP-4 PAdES-BASELINE-LT) ===")
    print("  [1] GREEN_VALID_SIG                     (Firma valida y LTV activo)")
    print("  [2] YELLOW_UNKNOWN_ISSUER_CRYPTO_INTACT (Cripto/hash integro, raiz RENIEC/TSA no confiada en lista local)")
    print("  [3] RED_INVALID_SIG                     (Firma invalida)")
    print("  [s] Saltar\n")

    for idx, row in enumerate(rows, start=1):
        doc_id = row["doc_id"]
        pdf_file = pdf_dir / f"{doc_id}.pdf"
        if not pdf_file.exists():
            continue
        cur_adobe = row.get("adobe_acrobat_status", "PENDING_MANUAL")
        if cur_adobe != "PENDING_MANUAL":
            continue
        print(f"\n[{idx}/{len(rows)}] Abriendo {pdf_file.name} ...")
        try:
            os.startfile(str(pdf_file))  # type: ignore[attr-defined]
        except Exception:
            print(f"  Abre manualmente: {pdf_file}")
        while True:
            ans = input("  Adobe Acrobat DC [1/2/3/s]: ").strip().lower()
            if ans == "s":
                break
            if ans in adobe_opts:
                row["adobe_acrobat_status"] = adobe_opts[ans]
                with csv_path.open("w", newline="", encoding="utf-8") as f:
                    w = csv.DictWriter(f, fieldnames=fieldnames)
                    w.writeheader()
                    w.writerows(rows)
                print(f"  -> Guardado: {row['adobe_acrobat_status']}")
                break
            print("  Entrada invalida. Escribe 1, 2, 3 o s.")
    print(f"[EXP-4] Actualizado {csv_path}")


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    default_out = base_dir / "datasets" / "exp4_pades_lt_validation.csv"

    parser = argparse.ArgumentParser(description="Valida corpus firmado PAdES-LT en EU DSS v6 (EXP-4).")
    parser.add_argument("--pdf-dir", required=True, help="Carpeta con los PDFs firmados exportados de Chaska")
    parser.add_argument("--eu-dss-url", default=DEFAULT_EU_DSS_URL, help="Endpoint base EU DSS REST")
    parser.add_argument("--validation-time-iso", default="2035-01-01T00:00:00Z", help="Fecha futura ISO-8601 para probar vigencia LTV")
    parser.add_argument("--skip-eu-dss", action="store_true")
    parser.add_argument("--interactive-adobe", action="store_true", help="Asistente para registrar resultados observados en Adobe Acrobat / ReFirma")
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args()

    out_path = Path(args.out)
    pdf_dir = Path(args.pdf_dir)

    if args.interactive_adobe:
        interactive_adobe_update(out_path, pdf_dir)
        return

    pdf_files = sorted(pdf_dir.glob("*.pdf"))
    if not pdf_files:
        raise SystemExit(f"No se encontraron archivos .pdf en {pdf_dir}")

    fieldnames = [
        "doc_id", "doc_stratum_mb", "signature_count", "has_preloaded_cert",
        "subfilter", "has_rfc3161", "has_dss", "dss_certs_count", "dss_ocsps_count", "dss_crls_count",
        "eu_dss_indication", "eu_dss_sub_indication", "eu_dss_profile",
        "eu_dss_crypto_intact", "eu_dss_crypto_valid", "eu_dss_timestamps", "eu_dss_revocations",
        "future_date_ltv_crypto_valid", "adobe_acrobat_status", "reniec_validator_status", "notes",
    ]
    mode = "w" if args.overwrite else "a"
    write_header = args.overwrite or (not out_path.exists() or out_path.stat().st_size == 0)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open(mode, newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if write_header:
            writer.writeheader()

        for pdf_path in pdf_files:
            raw = pdf_path.read_bytes()
            size_mb = round(len(raw) / (1024 * 1024), 3)
            has_cades = b"ETSI.CAdES.detached" in raw
            has_tsa = b"1.2.840.113549.1.9.16.2.14" in raw or b"/ETSI.RFC3161" in raw or b"/DocTimeStamp" in raw
            has_dss = b"/DSS" in raw
            dss_counts = inspect_pdf_dss_counts(raw)

            eu_ind = "SKIPPED"
            eu_sub = "NONE"
            eu_prof = "PENDING"
            c_intact = "UNKNOWN"
            c_valid = "UNKNOWN"
            ts_cnt = 0
            rev_cnt = 0
            future_crypto = "SKIPPED"
            notes = pdf_path.name

            if not args.skip_eu_dss and args.eu_dss_url:
                try:
                    res = call_eu_dss(args.eu_dss_url, raw, "", pdf_path.name)
                    p = parse_eu_dss_report(res)
                    eu_ind = str(p["indication"])
                    eu_sub = str(p["sub_indication"])
                    eu_prof = str(p["signature_format"])
                    c_intact = str(p["crypto_intact"])
                    c_valid = str(p["crypto_valid"])
                    ts_cnt = int(p["found_timestamps"])
                    rev_cnt = int(p["found_revocations"])
                    if args.validation_time_iso:
                        res_fut = call_eu_dss(args.eu_dss_url, raw, args.validation_time_iso, pdf_path.name)
                        pf = parse_eu_dss_report(res_fut)
                        future_crypto = str(pf["crypto_valid"])
                except Exception as exc:
                    eu_ind = "ERR_EU_DSS"
                    notes = f"{pdf_path.name} | {exc}"

            writer.writerow({
                "doc_id": pdf_path.stem,
                "doc_stratum_mb": size_mb,
                "signature_count": max(1, raw.count(b"/Type /Sig")),
                "has_preloaded_cert": "TRUE",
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
                "notes": notes,
            })
            print(
                f"[EXP-4] {pdf_path.name}: {size_mb} MB | CAdES={has_cades} | DSS={has_dss} "
                f"(C={dss_counts['dss_certs']},O={dss_counts['dss_ocsps']},R={dss_counts['dss_crls']}) | "
                f"EU_DSS={eu_ind}/{eu_sub} fmt={eu_prof} crypto={c_valid}"
            )


if __name__ == "__main__":
    main()
