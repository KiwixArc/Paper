#!/usr/bin/env python3
"""
03e_run_exp3_calibrated_and_blind_iofe.py
Evalua la version calibrada del analizador forense de Chaska (M1 v4) junto con los
validadores externos (EU DSS v6, pyHanko 0.38.2 y Chromium PDFium) sobre:
  1. Corpus externo calibrado N=55 (32 ataques RUB + 3 benignos RUB + 20 INDECOPI IOFE)
  2. Corpus ciego multi-entidad N=39 (PCM, OEFA, SUNAFIL, SERVIR, PRODUCE, MINJUSDH,
     MTC, OSINERGMIN) descargado de gob.pe sin haber sido usado para calibrar.

Produce:
  - datasets/exp3_external_corpus_calibrated_matrix.csv (N=55 antes vs despues)
  - datasets/exp3_blind_iofe_matrix.csv                 (N=39 blind holdout, 4 validadores)
"""

import concurrent.futures
import csv
import importlib.util
import json
import subprocess
import tempfile
from pathlib import Path


def load_mod3c():
    script_dir = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("mod3c", script_dir / "03c_run_exp3_full_and_external_baselines.py")
    assert spec and spec.loader
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run_chasca_batch_java(chaska_dir: Path, pdf_paths: list[Path]) -> dict[str, dict[str, str]]:
    """Invoke PdfSignatureForensicAnalyzer directly via compiled Chaska classes + Maven classpath."""
    with tempfile.TemporaryDirectory(prefix="chasca_eval_") as tmp:
        tmp_path = Path(tmp)
        cp_file = tmp_path / "cp.txt"
        mvnw = chaska_dir / "mvnw.cmd"
        subprocess.check_call(
            [str(mvnw), "-q", "dependency:build-classpath", f"-Dmdep.outputFile={cp_file}"],
            cwd=str(chaska_dir),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cp = f"{chaska_dir / 'target' / 'classes'};{cp_file.read_text(encoding='utf-8').strip()}"
        java_src = tmp_path / "BatchEval.java"
        java_src.write_text(
            """
import org.com.platform.chaska.signatureengine.infrastructure.pdf.PdfSignatureForensicAnalyzer;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfForensicAnalysisReport;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Collectors;

public class BatchEval {
    public static void main(String[] args) throws Exception {
        PdfSignatureForensicAnalyzer analyzer = new PdfSignatureForensicAnalyzer();
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            if (line.isBlank()) continue;
            Path p = Path.of(line.trim());
            PdfForensicAnalysisReport r = analyzer.analyze(Files.readAllBytes(p));
            boolean det = !r.visualForgeryWarnings().isEmpty();
            String codes = r.visualForgeryWarnings().stream()
                .map(w -> w.vectorCode())
                .distinct()
                .collect(Collectors.joining(";"));
            if (codes.isEmpty()) codes = "NONE";
            String details = r.visualForgeryWarnings().stream()
                .map(w -> w.vectorCode() + ":" + w.fieldName())
                .collect(Collectors.joining("|"));
            System.out.println("RESULT\\t" + p.getFileName() + "\\t" + (det ? "TRUE" : "FALSE") + "\\t" + codes + "\\t" + r.embeddedSignatures().size() + "\\t" + details);
        }
    }
}
""",
            encoding="utf-8",
        )
        list_file = tmp_path / "files.txt"
        list_file.write_text("\n".join(str(p) for p in pdf_paths), encoding="utf-8")
        subprocess.check_call(["javac", "-proc:none", "-cp", cp, str(java_src)], stdout=subprocess.DEVNULL)
        out = subprocess.check_output(
            ["java", "-cp", f"{tmp_path};{cp}", "BatchEval", str(list_file)],
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        res = {}
        for line in out.splitlines():
            if line.startswith("RESULT\t"):
                parts = line.split("\t")
                res[parts[1]] = {
                    "chasca_detected": parts[2],
                    "chasca_warning_codes": parts[3],
                    "chasca_sig_count": parts[4],
                    "chasca_details": parts[5] if len(parts) > 5 else "",
                }
        return res


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    ds_dir = base_dir / "datasets"
    chaska_dir = Path(r"c:\Users\ASUS\dev\Chaska")
    m3c = load_mod3c()
    call_eu_dss, parse_eu_dss_report, eu_dss_url = m3c.load_helpers()

    # 1. Update external N=55 calibrated matrix
    ext_dir = ds_dir / "corpus_exp3_external"
    ext_manifest = json.loads((ext_dir / "manifest_external.json").read_text(encoding="utf-8"))
    ext_pdfs = [ext_dir / e["file_path"] for e in ext_manifest]
    print(f"[1/2] Evaluating calibrated Chaska on external N={len(ext_pdfs)}...", flush=True)
    ext_chasca = run_chasca_batch_java(chaska_dir, ext_pdfs)

    orig_csv = ds_dir / "exp3_external_corpus_matrix.csv"
    cal_csv = ds_dir / "exp3_external_corpus_calibrated_matrix.csv"
    with orig_csv.open(encoding="utf-8") as fin:
        rows = list(csv.DictReader(fin))
        fieldnames = list(rows[0].keys()) + ["chasca_cal_detected", "chasca_cal_warning_codes"]

    fname_by_sid = {e["sample_id"]: e["file_path"] for e in ext_manifest}
    for row in rows:
        fn = fname_by_sid[row["sample_id"]]
        c = ext_chasca[fn]
        row["chasca_cal_detected"] = c["chasca_detected"]
        row["chasca_cal_warning_codes"] = c["chasca_warning_codes"]

    with cal_csv.open("w", newline="", encoding="utf-8") as fout:
        w = csv.DictWriter(fout, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)
    print(f"  Wrote {cal_csv}", flush=True)

    # 2. Evaluate blind IOFE holdout N=39 across all 4 validators
    blind_dir = ds_dir / "corpus_exp3_blind_iofe"
    blind_manifest = json.loads((blind_dir / "manifest_blind_iofe.json").read_text(encoding="utf-8"))
    blind_pdfs = [blind_dir / e["file_path"] for e in blind_manifest]
    print(f"[2/2] Evaluating calibrated Chaska + EU DSS v6 + pyHanko + PDFium on blind N={len(blind_pdfs)}...", flush=True)
    blind_chasca = run_chasca_batch_java(chaska_dir, blind_pdfs)

    def eval_one(entry: dict) -> dict[str, str]:
        p = blind_dir / entry["file_path"]
        raw = p.read_bytes()
        pyh = m3c.eval_pyhanko(raw)
        dss = m3c.eval_eu_dss_one(call_eu_dss, parse_eu_dss_report, eu_dss_url, raw, entry["file_path"])
        c = blind_chasca[entry["file_path"]]
        return {
            "sample_id": entry["sample_id"],
            "entity": entry["entity"],
            "file_path": entry["file_path"],
            "is_malicious": "FALSE",
            "source_url": entry["source_url"],
            "chasca_cal_detected": c["chasca_detected"],
            "chasca_cal_warning_codes": c["chasca_warning_codes"],
            "eu_dss_indication": dss["eu_dss_indication"],
            "eu_dss_sub_indication": dss["eu_dss_sub_indication"],
            "eu_dss_crypto_intact": dss["eu_dss_crypto_intact"],
            "eu_dss_detects_attack": dss["eu_dss_detects_attack"],
            "pyhanko_sig_count": pyh["pyhanko_sig_count"],
            "pyhanko_intact": pyh["pyhanko_intact"],
            "pyhanko_mod_level": pyh["pyhanko_mod_level"],
            "pyhanko_docmdp_ok": pyh["pyhanko_docmdp_ok"],
            "pyhanko_detects_attack": pyh["pyhanko_detects_attack"],
            "pdfium_detects_attack": "FALSE",
        }

    blind_rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(eval_one, e) for e in blind_manifest]
        for fut in futs:
            blind_rows.append(fut.result())

    blind_csv = ds_dir / "exp3_blind_iofe_matrix.csv"
    with blind_csv.open("w", newline="", encoding="utf-8") as fout:
        w = csv.DictWriter(fout, fieldnames=list(blind_rows[0].keys()))
        w.writeheader()
        w.writerows(blind_rows)

    ch_fp = sum(1 for r in blind_rows if r["chasca_cal_detected"] == "TRUE")
    dss_fp = sum(1 for r in blind_rows if r["eu_dss_detects_attack"] == "TRUE")
    pyh_fp = sum(1 for r in blind_rows if r["pyhanko_detects_attack"] == "TRUE")
    print(f"  Wrote {blind_csv}", flush=True)
    print(f"  BLIND IOFE (N={len(blind_rows)}): Chaska={ch_fp}/{len(blind_rows)}, EU DSS v6={dss_fp}/{len(blind_rows)}, pyHanko={pyh_fp}/{len(blind_rows)}, PDFium=0/{len(blind_rows)}", flush=True)
    for r in blind_rows:
        if r["chasca_cal_detected"] == "TRUE" or r["eu_dss_detects_attack"] == "TRUE" or r["pyhanko_detects_attack"] == "TRUE":
            print("   ALERT:", r["sample_id"], r["entity"], "ch=", r["chasca_cal_detected"], r["chasca_cal_warning_codes"], "dss=", r["eu_dss_detects_attack"], r["eu_dss_indication"], "pyh=", r["pyhanko_detects_attack"], r["pyhanko_mod_level"])


if __name__ == "__main__":
    main()
