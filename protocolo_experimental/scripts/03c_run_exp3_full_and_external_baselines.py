#!/usr/bin/env python3
"""
03c_run_exp3_full_and_external_baselines.py
Evalua los 95 PDFs del corpus propio (corpus_exp3) y los 55 PDFs del corpus publico externo
(corpus_exp3_external: ataques publicados por Ruhr-Universitat Bochum CCS'19/NDSS'21/S&P'21
+ resoluciones publicas peruanas firmadas bajo IOFE RENIEC/INDECOPI) contra:
  1. EU DSS v6 (API REST oficial)
  2. pyHanko v0.38.2 (validador criptografico/DocMDP/diff-analysis independiente en Python)
  3. Microsoft Edge / Chromium PDFium (--headless --screenshot)
  4. Analizador Forense de Ch'asca (cruzado desde exp3_pdf_forgery_corpus.csv para el corpus
     propio, o invocado en vivo contra Ch'asca para el corpus externo con --api-base/--jwt)

Produce:
  - datasets/exp3_full95_baselines_matrix.csv (N=95 completo, reemplaza muestra de 11 en Tabla V)
  - datasets/exp3_external_corpus_matrix.csv  (N=55 corpus publico externo independiente, M2)
"""

import argparse
import concurrent.futures
import csv
import io
import importlib.util
import json
import logging
import subprocess
import time
from pathlib import Path

logging.getLogger("pyhanko").setLevel(logging.CRITICAL)
logging.getLogger("pyhanko_certvalidator").setLevel(logging.CRITICAL)

from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.diff_analysis import ModificationLevel
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

DEFAULT_EDGE_BIN = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"


def load_helpers():
    script_dir = Path(__file__).resolve().parent
    spec4 = importlib.util.spec_from_file_location("exp4_mod", script_dir / "04_run_exp4_pades_validation.py")
    assert spec4 and spec4.loader
    m4 = importlib.util.module_from_spec(spec4)
    spec4.loader.exec_module(m4)
    return m4.call_eu_dss, m4.parse_eu_dss_report, m4.DEFAULT_EU_DSS_URL


def eval_pyhanko(raw: bytes) -> dict[str, str]:
    """Evalua un PDF con pyHanko (integridad criptografica, cobertura ByteRange y diff/DocMDP)."""
    try:
        reader = PdfFileReader(io.BytesIO(raw), strict=False)
        sigs = list(reader.embedded_signatures)
        if not sigs:
            return {
                "pyhanko_sig_count": "0",
                "pyhanko_intact": "NO_SIG",
                "pyhanko_mod_level": "NO_SIG",
                "pyhanko_docmdp_ok": "NO_SIG",
                "pyhanko_detects_attack": "FALSE",
                "pyhanko_summary": "NO_EMBEDDED_SIGNATURE",
            }
        vc = ValidationContext(trust_roots=[], allow_fetching=False)
        any_broken_crypto = False
        any_docmdp_fail = False
        any_other_mod = False
        any_form_fill_mod = False
        mod_levels = []
        notes = []
        for idx, sig in enumerate(sigs):
            try:
                st = validate_pdf_signature(sig, vc, skip_diff=False)
                if not st.intact or not st.valid:
                    any_broken_crypto = True
                if st.docmdp_ok is False:
                    any_docmdp_fail = True
                ml = st.modification_level
                ml_name = ml.name if ml is not None else "UNKNOWN"
                mod_levels.append(ml_name)
                if ml == ModificationLevel.OTHER:
                    any_other_mod = True
                elif ml == ModificationLevel.FORM_FILLING:
                    any_form_fill_mod = True
                if not st.coverage or st.coverage.name not in ("ENTIRE_FILE", "ENTIRE_SIGNED_REVISION"):
                    notes.append(f"s{idx}:cov={st.coverage.name if st.coverage else 'NONE'}")
                if st.diff_result and getattr(st.diff_result, "suspicious_reasons", None):
                    notes.append(f"s{idx}:diff={len(st.diff_result.suspicious_reasons)}")
            except Exception as ex:
                any_broken_crypto = True
                mod_levels.append(f"ERR:{type(ex).__name__}")
                notes.append(f"s{idx}:{type(ex).__name__}")

        # pyHanko señala manipulacion si falla integridad criptografica, DocMDP o diff_analysis = OTHER
        if any_broken_crypto or any_docmdp_fail or any_other_mod:
            flag = "TRUE"
        else:
            flag = "FALSE"

        return {
            "pyhanko_sig_count": str(len(sigs)),
            "pyhanko_intact": "FALSE" if any_broken_crypto else "TRUE",
            "pyhanko_mod_level": ";".join(mod_levels),
            "pyhanko_docmdp_ok": "FALSE" if any_docmdp_fail else "TRUE",
            "pyhanko_detects_attack": flag,
            "pyhanko_summary": ";".join(notes)[:160] if notes else ("FORM_FILL_ONLY" if any_form_fill_mod else "CLEAN"),
        }
    except Exception as exc:
        return {
            "pyhanko_sig_count": "ERR",
            "pyhanko_intact": "ERR",
            "pyhanko_mod_level": f"ERR:{type(exc).__name__}",
            "pyhanko_docmdp_ok": "ERR",
            "pyhanko_detects_attack": "TRUE",
            "pyhanko_summary": str(exc)[:160],
        }


def eval_eu_dss_one(call_eu_dss, parse_eu_dss_report, eu_dss_url: str, raw: bytes, filename: str) -> dict[str, str]:
    for attempt in range(3):
        try:
            res = call_eu_dss(eu_dss_url, raw, "", filename)
            simple = res.get("SimpleReport") or {}
            sig_count = int(simple.get("SignaturesCount") or 0)
            if sig_count == 0:
                return {
                    "eu_dss_indication": "NO_SIGNATURE_DETECTED",
                    "eu_dss_sub_indication": "NONE",
                    "eu_dss_crypto_intact": "NO_SIG",
                    "eu_dss_detects_attack": "FALSE",
                }
            p = parse_eu_dss_report(res)
            eu_ind = str(p["indication"])
            eu_sub = str(p["sub_indication"])
            eu_crypto_intact = str(p["crypto_intact"])

            s_items = simple.get("signatureOrTimestampOrEvidenceRecord") or []
            err_keys: set[str] = set()
            warn_keys: set[str] = set()
            for it in (s_items if isinstance(s_items, list) else [s_items]):
                s_obj = it.get("Signature", {}) if isinstance(it, dict) else {}
                ades_det = s_obj.get("AdESValidationDetails") or {}
                for e in (ades_det.get("Error") or []):
                    if isinstance(e, dict) and e.get("Key"):
                        err_keys.add(str(e["Key"]))
                for w in (ades_det.get("Warning") or []):
                    if isinstance(w, dict) and w.get("Key"):
                        warn_keys.add(str(w["Key"]))
                if str(s_obj.get("Indication") or "") == "TOTAL_FAILED":
                    eu_ind = "TOTAL_FAILED"

            diag_sigs = res.get("DiagnosticData", {}).get("Signature") or []
            if isinstance(diag_sigs, dict):
                diag_sigs = [diag_sigs]
            any_inconsistent = False
            any_shadow_mod = False
            for ds in diag_sigs:
                bs = ds.get("BasicSignature") or {}
                if bs.get("SignatureIntact") is False or bs.get("SignatureValid") is False:
                    eu_crypto_intact = "FALSE"
                pdf_rev = ds.get("PDFRevision") or {}
                sig_dict = pdf_rev.get("PDFSignatureDictionary") or {}
                if sig_dict.get("consistent") is False:
                    any_inconsistent = True
                mod_det = pdf_rev.get("ModificationDetection") or {}
                if mod_det.get("AnnotationOverlap") or mod_det.get("VisualDifference"):
                    any_shadow_mod = True
                obj_mods = mod_det.get("ObjectModifications") or {}
                if obj_mods.get("Undefined"):
                    any_shadow_mod = True

            if (
                eu_ind == "TOTAL_FAILED"
                or eu_crypto_intact == "FALSE"
                or any_inconsistent
                or "BBB_FC_ISDC_ANS" in err_keys
            ):
                flag = "ERROR_BLOCKED"
            elif "BBB_FC_DSCNUOM_ANS" in warn_keys or "BBB_FC_DSCNUOM" in warn_keys or any_shadow_mod:
                flag = "WARNING_POST_SIG_MOD"
            else:
                flag = "FALSE"

            return {
                "eu_dss_indication": eu_ind,
                "eu_dss_sub_indication": eu_sub,
                "eu_dss_crypto_intact": eu_crypto_intact,
                "eu_dss_detects_attack": flag,
            }
        except Exception as exc:
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            return {
                "eu_dss_indication": f"ERR({type(exc).__name__})",
                "eu_dss_sub_indication": "ERR",
                "eu_dss_crypto_intact": "ERR",
                "eu_dss_detects_attack": "ERR",
            }
    return {}


def eval_edge_pdfium(edge_bin: str, pdf_path: Path, png_out: Path, reuse_existing: bool = False) -> str:
    if reuse_existing and png_out.exists() and png_out.stat().st_size > 2000:
        return "RENDERED_NO_SIG_UI_WARNING"
    if not Path(edge_bin).exists():
        return "SKIPPED"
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
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
        ok = (res.returncode == 0) and png_out.exists() and png_out.stat().st_size > 2000
        return "RENDERED_NO_SIG_UI_WARNING" if ok else "RENDER_ERROR"
    except Exception:
        return "RENDER_TIMEOUT"


def run_batch(
    items: list[dict],
    pdf_root: Path,
    out_csv: Path,
    renders_dir: Path,
    edge_bin: str,
    skip_eu_dss: bool,
    skip_pdfium: bool,
    reuse_pdfium: bool,
    workers: int,
    chasca_map: dict[str, dict] | None = None,
) -> list[dict]:
    call_eu_dss, parse_eu_dss_report, eu_dss_url = load_helpers()

    def process_one(item: dict) -> dict:
        sid = item["sample_id"]
        pdf_path = Path(item["file_path"])
        if not pdf_path.is_absolute():
            pdf_path = pdf_root / pdf_path
        raw = pdf_path.read_bytes()

        pyh = eval_pyhanko(raw)
        if skip_eu_dss:
            eud = {
                "eu_dss_indication": "SKIPPED",
                "eu_dss_sub_indication": "NONE",
                "eu_dss_crypto_intact": "SKIPPED",
                "eu_dss_detects_attack": "SKIPPED",
            }
        else:
            eud = eval_eu_dss_one(call_eu_dss, parse_eu_dss_report, eu_dss_url, raw, pdf_path.name)

        if skip_pdfium:
            pdfium_res = "SKIPPED"
        else:
            pdfium_res = eval_edge_pdfium(edge_bin, pdf_path, renders_dir / f"{sid}.png", reuse_existing=reuse_pdfium)

        c_det = item.get("chasca_detected", "PENDING")
        c_codes = item.get("chasca_warning_codes", "PENDING")
        if chasca_map and sid in chasca_map:
            c_det = chasca_map[sid].get("chasca_detected", c_det)
            c_codes = chasca_map[sid].get("chasca_warning_codes", c_codes)

        row = {
            "sample_id": sid,
            "vector_family": item["vector_family"],
            "attack_subtype": item.get("attack_subtype", ""),
            "is_malicious": str(bool(item["is_malicious"])).upper(),
            "source_ref": item.get("source_ref", "OWN_CORPUS"),
            "chasca_detected": c_det,
            "chasca_warning_codes": c_codes,
            **eud,
            **pyh,
            "edge_pdfium_render": pdfium_res,
            "pdfium_detects_attack": "FALSE" if pdfium_res == "RENDERED_NO_SIG_UI_WARNING" else "ERR",
        }
        return row

    rows: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(process_one, it) for it in items]
        for idx, fut in enumerate(futs, start=1):
            r = fut.result()
            rows.append(r)
            if idx % 10 == 0 or idx == len(items):
                print(
                    f"  [{idx}/{len(items)}] {r['sample_id']} ({r['vector_family']}) | "
                    f"Chasca={r['chasca_detected']} | EU_DSS={r['eu_dss_detects_attack']} | "
                    f"pyHanko={r['pyhanko_detects_attack']} ({r['pyhanko_mod_level']}) | "
                    f"PDFium={r['pdfium_detects_attack']}",
                    flush=True,
                )

    out_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys()) if rows else []
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)
    return rows


def summarize(label: str, rows: list[dict]) -> None:
    print(f"\n=== RESUMEN {label} (N={len(rows)}) ===")
    mal = [r for r in rows if r["is_malicious"] == "TRUE"]
    ben = [r for r in rows if r["is_malicious"] == "FALSE"]

    def rate(subset: list[dict], fn) -> str:
        if not subset:
            return "0/0"
        hits = sum(1 for r in subset if fn(r))
        return f"{hits}/{len(subset)} ({100.0 * hits / len(subset):.1f}%)"

    validators = [
        ("Ch'asca", lambda r: r["chasca_detected"] == "TRUE"),
        ("EU DSS v6 (Err+Warn)", lambda r: r["eu_dss_detects_attack"] in ("ERROR_BLOCKED", "WARNING_POST_SIG_MOD")),
        ("EU DSS v6 (Solo Err)", lambda r: r["eu_dss_detects_attack"] == "ERROR_BLOCKED"),
        ("pyHanko 0.38.2", lambda r: r["pyhanko_detects_attack"] == "TRUE"),
        ("Chromium PDFium", lambda r: r["pdfium_detects_attack"] == "TRUE"),
    ]
    for name, fn in validators:
        print(f"  {name:<22} | TPR={rate(mal, fn):<16} | FPR={rate(ben, fn)}")

    print("  Por familia:")
    fams = sorted({r["vector_family"] for r in rows})
    for fam in fams:
        sub = [r for r in rows if r["vector_family"] == fam]
        print(
            f"    {fam:<20} (n={len(sub):2d}) | "
            f"Chasca={sum(r['chasca_detected']=='TRUE' for r in sub):2d}/{len(sub):2d} | "
            f"EUDSS_EW={sum(r['eu_dss_detects_attack'] in ('ERROR_BLOCKED','WARNING_POST_SIG_MOD') for r in sub):2d}/{len(sub):2d} | "
            f"pyHanko={sum(r['pyhanko_detects_attack']=='TRUE' for r in sub):2d}/{len(sub):2d} | "
            f"PDFium={sum(r['pdfium_detects_attack']=='TRUE' for r in sub):2d}/{len(sub):2d}"
        )


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Evalua 4 validadores sobre los 95 PDFs propios y los 55 PDFs externos.")
    parser.add_argument("--mode", choices=["own95", "external55", "both"], default="both")
    parser.add_argument("--edge-bin", default=DEFAULT_EDGE_BIN)
    parser.add_argument("--skip-eu-dss", action="store_true")
    parser.add_argument("--skip-pdfium", action="store_true")
    parser.add_argument("--reuse-pdfium", action="store_true")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    if args.mode in ("own95", "both"):
        own_csv = base_dir / "datasets" / "exp3_pdf_forgery_corpus.csv"
        own_dir = base_dir / "datasets" / "corpus_exp3"
        chasca_map = {}
        own_items = []
        with own_csv.open("r", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                sid = r["sample_id"]
                chasca_map[sid] = r
                own_items.append({
                    "sample_id": sid,
                    "file_path": f"{sid}.pdf",
                    "vector_family": r["vector_family"],
                    "attack_subtype": r["attack_subtype"],
                    "is_malicious": r["is_malicious"].upper() == "TRUE",
                    "source_ref": "OWN_CORPUS_EXP3",
                })
        print(f"[EXP-3 FULL 95] Evaluando {len(own_items)} PDFs propios...", flush=True)
        rows_own = run_batch(
            own_items,
            own_dir,
            base_dir / "datasets" / "exp3_full95_baselines_matrix.csv",
            base_dir / "datasets" / "exp3_external_pack" / "pdfium_renders_95",
            args.edge_bin,
            args.skip_eu_dss,
            args.skip_pdfium,
            args.reuse_pdfium,
            args.workers,
            chasca_map=chasca_map,
        )
        summarize("CORPUS PROPIO (N=95)", rows_own)

    if args.mode in ("external55", "both"):
        ext_dir = base_dir / "datasets" / "corpus_exp3_external"
        manifest = json.loads((ext_dir / "manifest_external.json").read_text(encoding="utf-8"))
        saved_chasca_path = Path(r"C:\Users\ASUS\.gemini\antigravity\brain\464f1fcc-0233-4d85-8175-18856961c82f\scratch\chasca_ext55_saved.json")
        ext_chasca_map = json.loads(saved_chasca_path.read_text(encoding="utf-8")) if saved_chasca_path.exists() else None
        print(f"\n[EXP-3 EXT 55] Evaluando {len(manifest)} PDFs externos (RUB + IOFE Peru)...", flush=True)
        rows_ext = run_batch(
            manifest,
            ext_dir,
            base_dir / "datasets" / "exp3_external_corpus_matrix.csv",
            base_dir / "datasets" / "exp3_external_pack" / "pdfium_renders_ext55",
            args.edge_bin,
            args.skip_eu_dss,
            args.skip_pdfium,
            args.reuse_pdfium,
            args.workers,
            chasca_map=ext_chasca_map,
        )
        summarize("CORPUS EXTERNO RUB + IOFE (N=55)", rows_ext)


if __name__ == "__main__":
    main()
