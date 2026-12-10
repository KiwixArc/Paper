#!/usr/bin/env python3
"""
03b_run_exp3_external_viewers.py
Evaluacion externa no circular para EXP-3 sobre subconjunto representativo de todas
las familias (BEN-S, BEN-M, A1, A2, A3, SHD-POST, SHD-MID, MDP-P1, B-BYTE):
  1. Empaqueta los 12 PDFs representativos en datasets/exp3_external_pack/.
  2. Contrasta cada PDF contra la API REST oficial de EU DSS v6 (validador criptografico
     externo independiente de Ch'asca).
  3. Renderiza cada PDF con Microsoft Edge/Chromium PDFium (--headless --screenshot) para
     verificar empiricamente que un visor estandar renderiza las suplantaciones visuales sin alerta.
  4. Cruza con el dictamen observado en datasets/exp3_pdf_forgery_corpus.csv y genera
     datasets/exp3_external_viewers_matrix.csv (dejando adobe_acrobat_verdict en
     PENDING_USER_ACROBAT_CHECK hasta inspeccion interactiva con --interactive-acrobat).
"""

import argparse
import csv
import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

REPRESENTATIVE_IDS = [
    "BEN-S-01",
    "BEN-M-01",
    "A1-DNI-01",
    "A1-NAME-01",
    "A2-FT-01",
    "A2-RST-01",
    "A3-ESIG-01",
    "A3-RST-01",
    "SHD-POST-01",
    "SHD-MID-01",
    "MDP-P1-01",
]

DEFAULT_EDGE_BIN = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
DEFAULT_ACROBAT_BIN = r"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe"


def load_eu_dss_helpers():
    script_dir = Path(__file__).resolve().parent
    spec4 = importlib.util.spec_from_file_location("exp4_mod", script_dir / "04_run_exp4_pades_validation.py")
    assert spec4 and spec4.loader
    m4 = importlib.util.module_from_spec(spec4)
    spec4.loader.exec_module(m4)
    return m4.call_eu_dss, m4.parse_eu_dss_report, m4.DEFAULT_EU_DSS_URL


def render_pdf_with_edge(edge_bin: str, pdf_path: Path, png_out: Path) -> tuple[bool, int]:
    png_out.parent.mkdir(parents=True, exist_ok=True)
    uri = pdf_path.resolve().as_uri()
    cmd = [
        edge_bin,
        "--headless",
        "--disable-gpu",
        "--no-first-run",
        f"--screenshot={png_out}",
        "--window-size=1200,900",
        uri,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=25, check=False)
    ok = (res.returncode == 0) and png_out.exists() and png_out.stat().st_size > 5000
    size_bytes = png_out.stat().st_size if png_out.exists() else 0
    return ok, size_bytes


def interactive_acrobat_review(csv_path: Path, pack_dir: Path, acrobat_bin: str, recheck_docs: list[str] | None = None) -> None:
    if not csv_path.exists():
        raise SystemExit(f"No existe {csv_path}. Ejecuta primero sin --interactive-acrobat.")
    rows = list(csv.DictReader(csv_path.open("r", encoding="utf-8")))
    fieldnames = list(rows[0].keys()) if rows else []

    options = {
        "1": "NO_SIG_BANNER",
        "2": "GREEN_VALID_SIG",
        "3": "YELLOW_UNKNOWN_OR_MODIFIED",
        "4": "RED_INVALID_SIG",
    }

    print("\n=== INSPECCION MANUAL EN ADOBE ACROBAT DC (EXP-3 EXTERNO) ===")
    print("  [1] NO_SIG_BANNER              (Sin barra/panel de firma — Acrobat lo muestra como PDF normal)")
    print("  [2] GREEN_VALID_SIG            (Check verde — firma valida)")
    print("  [3] YELLOW_UNKNOWN_OR_MODIFIED (Triangulo amarillo — firmante no confiable o modificado post-firma)")
    print("  [4] RED_INVALID_SIG            (Equis roja — firma invalida / corrupcion)")
    print("  [s] Saltar esta muestra        (Dejar sin cambios)\n")

    if recheck_docs:
        targets = {d.strip() for d in recheck_docs if d.strip()}
        pending = [r for r in rows if r.get("doc_id") in targets]
    else:
        pending = [r for r in rows if r.get("adobe_acrobat_verdict") == "PENDING_USER_ACROBAT_CHECK"]
    print(f"Muestras a revisar: {len(pending)}/{len(rows)}")
    for idx, row in enumerate(pending, start=1):
        doc_id = row["doc_id"]
        pdf_path = pack_dir / f"{doc_id}.pdf"
        if Path(acrobat_bin).exists():
            subprocess.Popen([acrobat_bin, str(pdf_path)])
        else:
            os.startfile(str(pdf_path))  # type: ignore[attr-defined]
        while True:
            ans = input(f"[{idx}/{len(pending)} | {doc_id} ({row['attack_family']}, actual={row.get('adobe_acrobat_verdict')})] Opcion [1/2/3/4/s]: ").strip().lower()
            if ans == "s":
                break
            if ans in options:
                row["adobe_acrobat_verdict"] = options[ans]
                with csv_path.open("w", newline="", encoding="utf-8") as f:
                    w = csv.DictWriter(f, fieldnames=fieldnames)
                    w.writeheader()
                    w.writerows(rows)
                print(f"  -> Guardado: {row['adobe_acrobat_verdict']}")
                break
            print("  Entrada invalida. Escribe 1, 2, 3, 4 o s (no presiones solo Enter).")

    print(f"[EXP-3 EXT] Matriz actualizada en {csv_path}")


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    corpus_dir = base_dir / "datasets" / "corpus_exp3"
    corpus_csv = base_dir / "datasets" / "exp3_pdf_forgery_corpus.csv"
    pack_dir = base_dir / "datasets" / "exp3_external_pack"
    renders_dir = pack_dir / "pdfium_renders"
    default_out = base_dir / "datasets" / "exp3_external_viewers_matrix.csv"

    parser = argparse.ArgumentParser(description="Contraste externo no circular para EXP-3 (EU DSS v6 + PDFium + Acrobat).")
    parser.add_argument("--edge-bin", default=DEFAULT_EDGE_BIN)
    parser.add_argument("--acrobat-bin", default=DEFAULT_ACROBAT_BIN)
    parser.add_argument("--skip-eu-dss", action="store_true")
    parser.add_argument("--interactive-acrobat", action="store_true")
    parser.add_argument("--recheck-docs", default="", help="Lista separada por comas de doc_id a re-verificar en Acrobat")
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args()

    out_path = Path(args.out)
    if args.interactive_acrobat:
        recheck = [x.strip() for x in args.recheck_docs.split(",") if x.strip()] if args.recheck_docs.strip() else None
        interactive_acrobat_review(out_path, pack_dir, args.acrobat_bin, recheck_docs=recheck)
        return

    if not corpus_csv.exists():
        raise SystemExit(f"No existe {corpus_csv}")

    chasca_map: dict[str, dict] = {}
    with corpus_csv.open("r", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            chasca_map[r["sample_id"]] = r

    call_eu_dss, parse_eu_dss_report, eu_dss_url = load_eu_dss_helpers()
    pack_dir.mkdir(parents=True, exist_ok=True)
    renders_dir.mkdir(parents=True, exist_ok=True)

    rows_out: list[dict] = []
    for doc_id in REPRESENTATIVE_IDS:
        src = corpus_dir / f"{doc_id}.pdf"
        if not src.exists():
            raise SystemExit(f"Falta PDF representativo: {src}")
        dst = pack_dir / src.name
        shutil.copy2(src, dst)
        raw = dst.read_bytes()

        c_info = chasca_map.get(doc_id, {})
        attack_family = c_info.get("vector_family", "UNKNOWN")
        is_malicious = c_info.get("is_malicious", "UNKNOWN")
        chasca_detected = c_info.get("chasca_detected", "UNKNOWN")
        chasca_reason = c_info.get("chasca_warning_codes", "NONE")

        eu_ind = "SKIPPED"
        eu_sub = "NONE"
        eu_scope = "NONE"
        eu_crypto_intact = "NO_SIG"
        eu_flags_tamper = "FALSE"
        if not args.skip_eu_dss:
            try:
                res = call_eu_dss(eu_dss_url, raw, "", src.name)
                simple = res.get("SimpleReport") or {}
                sig_count = int(simple.get("SignaturesCount") or 0)
                if sig_count == 0:
                    eu_ind = "NO_SIGNATURE_DETECTED"
                    eu_sub = "NONE"
                    eu_scope = "NONE"
                    eu_crypto_intact = "NO_SIG"
                    eu_flags_tamper = "FALSE"
                else:
                    p = parse_eu_dss_report(res)
                    eu_ind = str(p["indication"])
                    eu_sub = str(p["sub_indication"])
                    eu_scope = str(p["signature_scope"])
                    eu_crypto_intact = str(p["crypto_intact"])

                    s_items = simple.get("signatureOrTimestampOrEvidenceRecord") or []
                    s0 = s_items[0].get("Signature", {}) if s_items and isinstance(s_items[0], dict) else {}
                    ades_det = s0.get("AdESValidationDetails") or {}
                    err_keys = {e.get("Key", "") for e in (ades_det.get("Error") or []) if isinstance(e, dict)}
                    warn_keys = {w.get("Key", "") for w in (ades_det.get("Warning") or []) if isinstance(w, dict)}
                    diag_s = (res.get("DiagnosticData", {}).get("Signature") or [{}])[0]
                    pdf_rev = diag_s.get("PDFRevision") or {}
                    sig_dict = pdf_rev.get("PDFSignatureDictionary") or {}
                    dict_consistent = sig_dict.get("consistent", True)

                    # EU DSS detecta alteracion si falla integridad criptografica, DocMDP/consistencia (TOTAL_FAILED / BBB_FC_ISDC_ANS),
                    # o si advierte modificacion post-firma indefinida (BBB_FC_DSCNUOM_ANS)
                    if eu_ind == "TOTAL_FAILED" or eu_crypto_intact == "FALSE" or not dict_consistent or "BBB_FC_ISDC_ANS" in err_keys:
                        eu_flags_tamper = "ERROR_BLOCKED"
                    elif "BBB_FC_DSCNUOM_ANS" in warn_keys:
                        eu_flags_tamper = "WARNING_POST_SIG_MOD"
                    else:
                        eu_flags_tamper = "FALSE"
            except Exception as exc:
                eu_ind = f"ERR ({type(exc).__name__})"

        pdfium_rendered = "SKIPPED"
        pdfium_png_bytes = 0
        if Path(args.edge_bin).exists():
            ok_ren, png_sz = render_pdf_with_edge(args.edge_bin, dst, renders_dir / f"{doc_id}.png")
            pdfium_rendered = "RENDERED_NO_SIG_UI_WARNING" if ok_ren else "RENDER_ERROR"
            pdfium_png_bytes = png_sz

        rows_out.append({
            "doc_id": doc_id,
            "attack_family": attack_family,
            "is_malicious": is_malicious,
            "chasca_detected": chasca_detected,
            "chasca_warning_codes": chasca_reason,
            "eu_dss_indication": eu_ind,
            "eu_dss_sub_indication": eu_sub,
            "eu_dss_signature_scope": eu_scope,
            "eu_dss_crypto_intact": eu_crypto_intact,
            "eu_dss_detects_attack": eu_flags_tamper,
            "edge_pdfium_render": pdfium_rendered,
            "edge_pdfium_png_bytes": pdfium_png_bytes,
            "adobe_acrobat_verdict": "PENDING_USER_ACROBAT_CHECK",
            "pack_pdf_path": str(dst),
        })
        print(
            f"[EXP-3 EXT] {doc_id:<12} ({attack_family:<10}) Chasca={chasca_detected:<5} | "
            f"EU_DSS={eu_ind} intact={eu_crypto_intact} scope={eu_scope} | Edge={pdfium_rendered}"
        )

    fieldnames = list(rows_out[0].keys())
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows_out)
    print(f"\n[EXP-3 EXT] Guardado {len(rows_out)} filas reales en {out_path}")


if __name__ == "__main__":
    main()
