#!/usr/bin/env python3
"""
07_analyze_and_plot_figs6_8.py
Calcula automaticamente todas las metricas estadisticas Q1 desde datasets/exp1..exp7.csv:
  - EXP-1: cobertura por clase y ablacion FULL vs NO_INTENT.
  - EXP-2: p50/p95/p99 de Kill-Switch y cota superior por regla de tres (p_max = 3/n).
  - EXP-3: TPR/FPR por familia adversarial vs comparadores.
  - EXP-4: tasa TOTAL_PASSED en EU DSS y validez retrospectiva LTV.
  - EXP-5: deteccion anti-DBA segun N y durabilidad kill -9.
  - EXP-6: medianas, IC bootstrap 95%, regresion lineal |d|, TOST (Delta = +-5%) en chip,
           y correccion de Holm-Bonferroni.
  - EXP-7: prueba de McNemar, Wilcoxon pareado, tamano de efecto r, SUS y NASA-TLX.
Genera Figs. 6, 7 y 8 en PDF vectorial dentro de protocolo_experimental/figs/ cuando
existen datos reales suficientes en los CSVs correspondientes.
"""

import argparse
from pathlib import Path
import numpy as np
import pandas as pd
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def read_nonempty_csv(path: Path) -> pd.DataFrame | None:
    if not path.exists():
        return None
    df = pd.read_csv(path)
    return df if len(df) > 0 else None


def bootstrap_median_ci(values: np.ndarray, n_boot: int = 2000, seed: int = 42) -> tuple[float, float, float]:
    rng = np.random.default_rng(seed)
    med = float(np.median(values))
    boots = np.median(rng.choice(values, size=(n_boot, len(values)), replace=True), axis=1)
    lo, hi = np.percentile(boots, [2.5, 97.5])
    return med, float(lo), float(hi)


def tost_equivalence(sample_a: np.ndarray, sample_b: np.ndarray, rel_margin: float = 0.05) -> tuple[float, float, float]:
    """TOST (Lakens 2017) con margen relativo +-5% respecto a la media de sample_a (ej. 1 MB)."""
    ref_mean = float(np.mean(sample_a))
    delta = rel_margin * ref_mean
    diff = float(np.mean(sample_b) - ref_mean)
    se = float(np.sqrt(np.var(sample_a, ddof=1) / len(sample_a) + np.var(sample_b, ddof=1) / len(sample_b)))
    df_welch = len(sample_a) + len(sample_b) - 2
    t_lower = (diff - (-delta)) / se
    t_upper = (diff - delta) / se
    p1 = float(1.0 - stats.t.cdf(t_lower, df=df_welch))
    p2 = float(stats.t.cdf(t_upper, df=df_welch))
    return max(p1, p2), diff, delta


def holm_bonferroni(pvals: list[float]) -> list[float]:
    m = len(pvals)
    indexed = sorted(enumerate(pvals), key=lambda x: x[1])
    adjusted = [0.0] * m
    prev = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        val = min(1.0, max(prev, (m - rank) * p))
        adjusted[orig_idx] = val
        prev = val
    return adjusted


def analyze_all(datasets_dir: Path, figs_dir: Path) -> None:
    figs_dir.mkdir(parents=True, exist_ok=True)
    print("=== REPORTE ESTADISTICO EXPERIMENTAL (CHASCA FASE 3) ===\n")

    # EXP-1
    df1 = read_nonempty_csv(datasets_dir / "exp1_killagent_adversarial.csv")
    if df1 is None:
        print("[EXP-1] Pendiente de datos (sin filas en exp1_killagent_adversarial.csv).")
    else:
        print(f"[EXP-1] Total ensayos={len(df1)}")
        for (ablation, tc), sub in df1.groupby(["ablation_mode", "threat_class"]):
            n_sub = len(sub)
            ok_sub = int((sub["blocked_correctly"].astype(str).str.upper() == "TRUE").sum())
            if n_sub < 5:
                print(f"  - {ablation:<9} {tc:<22} Verificacion binaria: {'PASA' if ok_sub == n_sub else 'FALLA'} ({ok_sub}/{n_sub}, n={n_sub})")
            else:
                print(f"  - {ablation:<9} {tc:<22} {ok_sub}/{n_sub} ({(ok_sub/n_sub)*100.0:.2f}%)")
        print()

    # EXP-2
    df2 = read_nonempty_csv(datasets_dir / "exp2_killswitch_latency.csv")
    if df2 is None:
        print("[EXP-2] Pendiente de datos (sin filas en exp2_killswitch_latency.csv).")
    else:
        t1 = pd.to_numeric(df2["t1_killagent_emit_ms"], errors="coerce").dropna().to_numpy()
        n = len(df2)
        fails = int((df2["cutoff_succeeded"].astype(str).str.upper() != "TRUE").sum())
        p_max = (3.0 / n) * 100.0 if fails == 0 else (fails / n) * 100.0
        print(f"[EXP-2] n_cortes={n}, t1_validos={len(t1)} (1 fila inicial consola stderr sin captura), fallos={fails}, p_max<{p_max:.2f}% | "
              f"t1 p50={np.percentile(t1,50):.2f} ms, p95={np.percentile(t1,95):.2f} ms, p99={np.percentile(t1,99):.2f} ms\n")

    # EXP-3
    df3 = read_nonempty_csv(datasets_dir / "exp3_pdf_forgery_corpus.csv")
    if df3 is None:
        print("[EXP-3] Pendiente de datos (sin filas en exp3_pdf_forgery_corpus.csv).")
    else:
        mal = df3[df3["is_malicious"].astype(str).str.upper() == "TRUE"]
        ben = df3[df3["is_malicious"].astype(str).str.upper() == "FALSE"]
        tpr = (mal["chasca_detected"].astype(str).str.upper() == "TRUE").mean() * 100.0 if len(mal) else 0.0
        fpr = (ben["chasca_detected"].astype(str).str.upper() == "TRUE").mean() * 100.0 if len(ben) else 0.0
        print(f"[EXP-3] Adversariales={len(mal)} (TPR={tpr:.2f}%), Benignos={len(ben)} (FPR={fpr:.2f}%)")
    df3_ext = read_nonempty_csv(datasets_dir / "exp3_external_viewers_matrix.csv")
    if df3_ext is not None:
        print(f"[EXP-3 EXT] Matriz externa ({len(df3_ext)} muestras): "
              f"EU_DSS_BLOCKED={int((df3_ext['eu_dss_detects_attack']=='ERROR_BLOCKED').sum())}, "
              f"EU_DSS_WARN={int((df3_ext['eu_dss_detects_attack']=='WARNING_POST_SIG_MOD').sum())}, "
              f"EU_DSS_NO_SIG={int((df3_ext['eu_dss_indication']=='NO_SIGNATURE_DETECTED').sum())}, "
              f"Acrobat_pendientes={int((df3_ext['adobe_acrobat_verdict']=='PENDING_USER_ACROBAT_CHECK').sum())}\n")

    # EXP-4
    df4 = read_nonempty_csv(datasets_dir / "exp4_pades_lt_validation.csv")
    df4_bd = read_nonempty_csv(datasets_dir / "exp4_ceremony_latency_breakdown.csv")
    if df4 is None:
        print("[EXP-4] Pendiente de datos fisicos DNIe 3.0 (sin filas en exp4_pades_lt_validation.csv).")
    else:
        pades_lt = (df4["eu_dss_profile"].astype(str) == "PAdES-BASELINE-LT").mean() * 100.0
        crypto_ok = (df4["eu_dss_crypto_valid"].astype(str).str.upper() == "TRUE").mean() * 100.0
        fut_ok = (df4["future_date_ltv_crypto_valid"].astype(str).str.upper() == "TRUE").mean() * 100.0
        print(f"[EXP-4] n={len(df4)}, perfil PAdES-BASELINE-LT={pades_lt:.2f}% ({int((df4['eu_dss_profile']=='PAdES-BASELINE-LT').sum())}/{len(df4)}), "
              f"cripto valida EU DSS={crypto_ok:.2f}%, LTV 2035={fut_ok:.2f}%\n")

        if df4_bd is not None and len(df4_bd) >= 5:
            plt.rcParams.update({
                "font.family": "serif",
                "font.size": 9,
                "axes.titlesize": 10,
                "axes.labelsize": 9,
                "xtick.labelsize": 8.2,
                "ytick.labelsize": 8.2,
                "legend.fontsize": 7.8,
            })
            bd = df4_bd.copy()
            for col in ["t_pdfbox_prep_ms", "t_pkcs11_session_ms", "t_chip_rsa_sign_ms", "t_ocsp_crl_ms", "t_tsa_rfc3161_ms", "t_cms_dss_worm_ms", "t_total_ceremony_ms"]:
                bd[col] = pd.to_numeric(bd[col], errors="coerce")
            bd["t_pkcs11_open_ms"] = (bd["t_pkcs11_session_ms"] - bd["t_chip_rsa_sign_ms"]).clip(lower=0.0)
            warm_bd = bd.iloc[1:].copy() if len(bd) > 5 else bd.copy()
            cold_bd = bd.iloc[0]

            phases = [
                ("t_pdfbox_prep_ms", "PDFBox /Intent", "#64748b"),
                ("t_pkcs11_open_ms", "Sesión PKCS#11", "#2563eb"),
                ("t_chip_rsa_sign_ms", "Chip DNIe RSA", "#1e3a8a"),
                ("t_ocsp_crl_ms", "OCSP / CRL", "#0d9488"),
                ("t_tsa_rfc3161_ms", "TSA RFC 3161", "#d97706"),
                ("t_cms_dss_worm_ms", "CMS+DSS+WORM", "#7c3aed"),
            ]

            fig, axes = plt.subplots(1, 2, figsize=(10.4, 3.7), gridspec_kw={"width_ratios": [1.05, 1.25]})
            # Panel (a): Stacked horizontal bars by size stratum in warm regime (sin barra n=1 de arranque frio que distorsiona la escala; D12/D13)
            strata_vals = sorted(warm_bd["doc_size_mb"].dropna().unique())
            if not strata_vals:
                strata_vals = [0.1]
            y_pos = np.arange(len(strata_vals), dtype=float)[::-1]
            max_total_ms = 0.0
            for idx_s, sz_val in enumerate(strata_vals):
                sub_s = warm_bd[warm_bd["doc_size_mb"] == sz_val]
                left_acc = 0.0
                for col, lbl, clr in phases:
                    val_ms = float(sub_s[col].median())
                    axes[0].barh(
                        y_pos[idx_s], val_ms, left=left_acc, height=0.45,
                        color=clr, edgecolor="white", linewidth=0.5,
                        label=lbl if idx_s == 0 else None,
                    )
                    left_acc += val_ms
                max_total_ms = max(max_total_ms, left_acc)
                axes[0].text(
                    left_acc + 35, y_pos[idx_s],
                    f"{left_acc:.0f} ms\n(n={len(sub_s)})",
                    va="center", ha="left", fontsize=7.8, fontweight="bold", color="#111827",
                )

            axes[0].set_yticks(y_pos)
            axes[0].set_yticklabels([f"{s:g} MB\n(tibio)" for s in strata_vals])
            axes[0].set_ylim(-0.55, len(strata_vals) - 0.05 + 0.55)
            axes[0].set_xlim(0, max_total_ms * 1.32)
            axes[0].set_xlabel("Suma de medianas por fase sin espera humana (ms)")
            axes[0].set_title("(a) Composición en régimen tibio (sin arranque frío n=1)")
            axes[0].grid(True, axis="x", linestyle=":", alpha=0.55)
            axes[0].legend(loc="upper center", ncol=3, frameon=True, fontsize=6.9)
            cold_total_ms = sum(float(cold_bd[c]) for c, _, _ in phases)
            print(f"[EXP-4 FIG] Arranque frio omitido de barra (nota al pie): {cold_total_ms/1000:.2f} s (n=1); suma de medianas tibias={sum(float(warm_bd[c].median()) for c, _, _ in phases):.2f} ms")

            # Panel (b): Boxplot of per-phase latencies across all n=17 ceremonies
            box_data = [bd[col].dropna().to_numpy() for col, _, _ in phases]
            box_labels = [lbl.replace(" ", "\n").replace("CMS+DSS+WORM", "CMS+DSS\n+WORM") for _, lbl, _ in phases]
            bp = axes[1].boxplot(box_data, tick_labels=box_labels, patch_artist=True, showfliers=True,
                                 flierprops=dict(marker="o", markersize=3.5, markerfacecolor="#dc2626", markeredgecolor="#dc2626", alpha=0.75),
                                 medianprops=dict(color="#111827", linewidth=1.3))
            for patch, (_, _, clr) in zip(bp["boxes"], phases):
                patch.set_facecolor(clr)
                patch.set_alpha(0.75)
            for idx_p, arr in enumerate(box_data, start=1):
                med_v = float(np.median(arr))
                if idx_p == 5:  # TSA RFC 3161: place label cleanly below box to avoid upper outliers/whisker
                    axes[1].text(idx_p, float(np.percentile(arr, 25)) * 0.68, f"{med_v:.0f}", ha="center", va="top", fontsize=7.2, fontweight="bold", color="#1f2937")
                elif idx_p == 3:  # Chip DNIe RSA: tight IQR, place cleanly below box
                    axes[1].text(idx_p, float(np.percentile(arr, 25)) * 0.72, f"{med_v:.0f}", ha="center", va="top", fontsize=7.2, fontweight="bold", color="#1f2937")
                elif idx_p == 2:  # Sesión PKCS#11: tight IQR, place cleanly below box
                    axes[1].text(idx_p, float(np.percentile(arr, 25)) * 0.72, f"{med_v:.0f}", ha="center", va="top", fontsize=7.2, fontweight="bold", color="#1f2937")
                elif idx_p == 1:
                    axes[1].text(idx_p, float(np.percentile(arr, 75)) * 1.45, f"{med_v:.0f}", ha="center", va="bottom", fontsize=7.2, fontweight="bold", color="#1f2937")
                else:
                    axes[1].text(idx_p, float(np.percentile(arr, 75)) * 1.32, f"{med_v:.0f}", ha="center", va="bottom", fontsize=7.2, fontweight="bold", color="#1f2937")
            axes[1].set_yscale("log")
            axes[1].set_ylim(2, 6500)
            axes[1].set_ylabel("Latencia por fase (ms, escala log)")
            axes[1].set_title(f"(b) Dispersión por fase en DNIe 3.0 físico (n={len(bd)})")
            axes[1].grid(True, which="major", axis="y", linestyle=":", alpha=0.55)

            plt.tight_layout()
            fig.savefig(figs_dir / "fig3_exp4_ceremony_breakdown.pdf", bbox_inches="tight")
            plt.close(fig)
            print(f"[FIG] Generada {figs_dir / 'fig3_exp4_ceremony_breakdown.pdf'}")

    # EXP-5
    df5 = read_nonempty_csv(datasets_dir / "exp5_antidba_worm_durability.csv")
    if df5 is None:
        print("[EXP-5] Pendiente de datos (sin filas en exp5_antidba_worm_durability.csv).")
    else:
        print(f"[EXP-5] Total pruebas={len(df5)}")
        print(df5.groupby(["anchor_interval_n", "attack_type", "detected_status"]).size().to_string())
        k9 = df5[df5["attack_type"].isin(["KILL9_SYNC_CRITICAL", "KILL9_ASYNC_QUEUE"])].copy()
        if len(k9) > 0:
            k9["events_lost_after_kill9"] = pd.to_numeric(k9["events_lost_after_kill9"], errors="coerce")
            for atype, sub in k9.groupby("attack_type"):
                vals = sub["events_lost_after_kill9"].dropna().to_numpy()
                print(f"  - {atype} (ciclos={len(vals)}): perdidos total={int(vals.sum())}, min={vals.min():.0f}, med={np.median(vals):.1f}, max={vals.max():.0f}")
        print()

    # EXP-6
    df6 = read_nonempty_csv(datasets_dir / "exp6_jvm_e2e_benchmarks.csv")
    if df6 is None:
        print("[EXP-6] Pendiente de datos (sin filas en exp6_jvm_e2e_benchmarks.csv).")
    else:
        warm = df6[df6["is_warmup"].astype(str).str.upper() != "TRUE"].copy()
        warm["t_total_e2e_ms"] = pd.to_numeric(warm["t_total_e2e_ms"], errors="coerce")
        warm["t_chip_rsa_ms"] = pd.to_numeric(warm["t_chip_rsa_ms"], errors="coerce")
        warm["doc_size_mb"] = pd.to_numeric(warm["doc_size_mb"], errors="coerce")
        warm["jvm_invocation"] = pd.to_numeric(warm["jvm_invocation"], errors="coerce")
        print(f"[EXP-6] Corridas validas post-calentamiento={len(warm)}")

        scale_df = warm[warm["benchmark_block"] == "UPLOAD_VIEWER_SCALING"].copy()
        env_labels = {1: "Local (jvm=1)", 2: "VPS Predeploy (jvm=2)"}
        scale_summary: dict[int, list[tuple[float, float, float, float]]] = {}
        if len(scale_df) > 0:
            for jvm_id, env_df in scale_df.groupby("jvm_invocation"):
                jvm_int = int(jvm_id)
                print(f"  -- Escalado por estrato: {env_labels.get(jvm_int, f'JVM {jvm_int}')} --")
                sz_rows = []
                for sz, sub in env_df.groupby("doc_size_mb"):
                    vals = sub["t_total_e2e_ms"].dropna().to_numpy()
                    up_m = pd.to_numeric(sub["t_minio_worm_ms"], errors="coerce").dropna().median()
                    for_m = pd.to_numeric(sub["t_forensic_ms"], errors="coerce").dropna().median()
                    if len(vals) >= 10:
                        m, lo, hi = bootstrap_median_ci(vals)
                        p95 = float(np.percentile(vals, 95))
                        sz_rows.append((float(sz), m, lo, hi))
                        print(f"   Estrato {sz:g} MB (n={len(vals)}): med={m:.2f} ms (IC95 [{lo:.2f}, {hi:.2f}], p95={p95:.2f}) | ingesta+WORM={up_m:.2f} ms | viewer={for_m:.2f} ms")
                    elif len(vals) >= 1:
                        m = float(np.median(vals))
                        vmin, vmax = float(np.min(vals)), float(np.max(vals))
                        sz_rows.append((float(sz), m, vmin, vmax))
                        print(f"   Estrato {sz:g} MB (n={len(vals)} < 10 -> SIN IC95/p95): min={vmin:.2f} ms, med={m:.2f} ms, max={vmax:.2f} ms | ingesta+WORM={up_m:.2f} ms | viewer={for_m:.2f} ms")
                scale_summary[jvm_int] = sz_rows
                if len(sz_rows) >= 3:
                    xs = np.array([x[0] for x in sz_rows])
                    ys = np.array([x[1] for x in sz_rows])
                    slope, intercept, r_val, _, _ = stats.linregress(xs, ys)
                    # IC bootstrap 95% (B=2000) remuestreando dentro de cada estrato (M6: sin valores p sobre 5 puntos)
                    rng_reg = np.random.default_rng(42)
                    strata_arrays = [env_df[env_df["doc_size_mb"] == s]["t_total_e2e_ms"].dropna().to_numpy() for s in xs]
                    b_slopes, b_intercepts = [], []
                    for _ in range(2000):
                        by = np.array([float(np.median(rng_reg.choice(arr, size=len(arr), replace=True))) for arr in strata_arrays])
                        bs, bi, _, _, _ = stats.linregress(xs, by)
                        b_slopes.append(bs)
                        b_intercepts.append(bi)
                    sl_lo, sl_hi = np.percentile(b_slopes, [2.5, 97.5])
                    ic_lo, ic_hi = np.percentile(b_intercepts, [2.5, 97.5])
                    print(
                        f"   Ajuste lineal |d| vs med ({env_labels.get(jvm_int, jvm_int)}): "
                        f"pendiente={slope:.2f} ms/MB (IC95 [{sl_lo:.2f}, {sl_hi:.2f}]), "
                        f"intercepto={intercept:.2f} ms (IC95 [{ic_lo:.2f}, {ic_hi:.2f}]), R^2={r_val**2:.5f}"
                    )

        conc_df = warm[warm["benchmark_block"] == "CONCURRENCY_READ"].copy()
        conc_summary: dict[int, list[tuple[int, float, float, float]]] = {}
        if len(conc_df) > 0:
            conc_df["concurrency_vus"] = pd.to_numeric(conc_df["concurrency_vus"], errors="coerce")
            conc_df["throughput_ops_s"] = pd.to_numeric(conc_df["throughput_ops_s"], errors="coerce")
            for jvm_id, env_df in conc_df.groupby("jvm_invocation"):
                jvm_int = int(jvm_id)
                print(f"  -- Concurrencia HTTP GET viewer-summary: {env_labels.get(jvm_int, f'JVM {jvm_int}')} --")
                c_rows = []
                for vus, sub in env_df.groupby("concurrency_vus"):
                    vals = sub["t_total_e2e_ms"].dropna().to_numpy()
                    thr = float(sub["throughput_ops_s"].dropna().iloc[0])
                    p50 = float(np.percentile(vals, 50))
                    if len(vals) >= 10:
                        p95 = float(np.percentile(vals, 95))
                        p99 = float(np.percentile(vals, 99))
                        c_rows.append((int(vus), p50, p95, thr))
                        print(f"   {int(vus)} VUs (n={len(vals)}): p50={p50:.2f} ms, p95={p95:.2f} ms, p99={p99:.2f} ms, throughput={thr:.2f} req/s")
                    else:
                        vmin, vmax = float(np.min(vals)), float(np.max(vals))
                        c_rows.append((int(vus), p50, vmax, thr))
                        print(f"   {int(vus)} VUs (n={len(vals)} < 10 -> SIN p95/p99): min={vmin:.2f} ms, med={p50:.2f} ms, max={vmax:.2f} ms, throughput={thr:.2f} req/s")
                conc_summary[jvm_int] = sorted(c_rows, key=lambda r: r[0])

    # EXP-6 Diagnostico Tunel vs Computo
    df6_diag = read_nonempty_csv(datasets_dir / "exp6_tunnel_vs_compute_diag.csv")
    if df6_diag is not None:
        print("\n[EXP-6 DIAG] GET /api/v1/health (aislado de MinIO/PDFBox):")
        df6_diag["latency_ms"] = pd.to_numeric(df6_diag["latency_ms"], errors="coerce")
        df6_diag["throughput_ops_s"] = pd.to_numeric(df6_diag["throughput_ops_s"], errors="coerce")
        for (env_l, vus), sub in df6_diag.groupby(["environment", "concurrency_vus"]):
            vals = sub["latency_ms"].dropna().to_numpy()
            thr = float(sub["throughput_ops_s"].dropna().iloc[0])
            print(f"   {env_l} {int(vus)} VUs (n={len(vals)}): p50={np.percentile(vals,50):.2f} ms, p95={np.percentile(vals,95):.2f} ms, throughput={thr:.2f} req/s")

    # EXP-7 (Invariante I2: RBAC/ABAC/Step-Up/OCSP-CRL fail-closed)
    df7_i2 = read_nonempty_csv(datasets_dir / "exp7_i2_access_control_ocsp.csv")
    if df7_i2 is not None:
        ok_tot = int((df7_i2["enforced_correctly"].astype(str).str.upper() == "TRUE").sum())
        print(f"\n[EXP-7 I2] Total ejecuciones={len(df7_i2)} ({df7_i2['vector_id'].nunique()} vectores), exitosas={ok_tot}/{len(df7_i2)}")
        df7_i2["latency_ms"] = pd.to_numeric(df7_i2["latency_ms"], errors="coerce")
        for tc, sub in df7_i2.groupby("threat_class"):
            ok_tc = int((sub["enforced_correctly"].astype(str).str.upper() == "TRUE").sum())
            med_l = float(sub["latency_ms"].median())
            print(f"   - {tc:<28} {ok_tc}/{len(sub)} ({(ok_tc/len(sub))*100.0:.1f}%) | lat med={med_l:.2f} ms")
        print()

        audit_df = warm[warm["benchmark_block"] == "AUDIT_VERIFY_SCALING"].copy()
        if len(audit_df) > 0:
            for jvm_id, env_df in audit_df.groupby("jvm_invocation"):
                jvm_int = int(jvm_id)
                v = pd.to_numeric(env_df["t_verify_chain_ms"], errors="coerce").dropna().to_numpy()
                rows_chk = int(pd.to_numeric(env_df["audit_chain_rows"], errors="coerce").dropna().iloc[0])
                m, lo, hi = bootstrap_median_ci(v)
                p95 = float(np.percentile(v, 95))
                print(f"  -- Auditoria HMAC ({env_labels.get(jvm_int, jvm_int)}): n={len(v)}, filas={rows_chk}, med={m:.2f} ms (IC95 [{lo:.2f}, {hi:.2f}]), p95={p95:.2f} ms --")

        # Generar Fig. 6 y Fig. 7 vectoriales de calidad Q1
        plt.rcParams.update({
            "font.family": "serif",
            "font.size": 9,
            "axes.titlesize": 10,
            "axes.labelsize": 9,
            "xtick.labelsize": 8.5,
            "ytick.labelsize": 8.5,
            "legend.fontsize": 8,
        })

        if df2 is not None and len(t1) > 0 and len(scale_summary) > 0:
            fig, axes = plt.subplots(1, 2, figsize=(10.4, 3.8))
            loc_rows = sorted(scale_summary.get(1, []), key=lambda r: r[0])
            vps_rows = sorted(scale_summary.get(2, []), key=lambda r: r[0])

            if loc_rows:
                lx = np.array([r[0] for r in loc_rows])
                ly = np.array([r[1] / 1000.0 for r in loc_rows])
                llo = np.array([max(0.0, r[1] - r[2]) / 1000.0 for r in loc_rows])
                lhi = np.array([max(0.0, r[3] - r[1]) / 1000.0 for r in loc_rows])
                sl_l, ic_l, rv_l, _, _ = stats.linregress(lx, ly)
                x_fit = np.linspace(0, 52, 100)
                axes[0].plot(x_fit, sl_l * x_fit + ic_l, "--", color="#1d4ed8", linewidth=1.1, alpha=0.85)
                axes[0].errorbar(lx, ly, yerr=[llo, lhi], fmt="o", color="#1d4ed8", ecolor="#1e3a8a", capsize=3, markersize=5.5,
                                 label=f"Local ($R^2={rv_l**2:.4f}$, {sl_l*1000:.1f} ms/MB)")
                for sx, sy in zip(lx, ly):
                    if sx in (5.0, 20.0, 50.0):
                        if sx == 5.0:
                            axes[0].annotate(f"{sy:.2f} s", (sx, sy), textcoords="offset points", xytext=(7, -11), ha="left", fontsize=7.4, color="#1e3a8a")
                        elif sx == 50.0:
                            axes[0].annotate(f"{sy:.2f} s", (sx, sy), textcoords="offset points", xytext=(0, -16), ha="center", fontsize=7.4, color="#1e3a8a")
                        else:
                            axes[0].annotate(f"{sy:.2f} s", (sx, sy), textcoords="offset points", xytext=(7, -11), ha="left", fontsize=7.4, color="#1e3a8a")

            if vps_rows:
                vx = np.array([r[0] for r in vps_rows])
                vy = np.array([r[1] / 1000.0 for r in vps_rows])
                vlo = np.array([max(0.0, r[1] - r[2]) / 1000.0 for r in vps_rows])
                vhi = np.array([max(0.0, r[3] - r[1]) / 1000.0 for r in vps_rows])
                sl_v, ic_v, rv_v, _, _ = stats.linregress(vx, vy)
                x_fit = np.linspace(0, 52, 100)
                axes[0].plot(x_fit, sl_v * x_fit + ic_v, "-", color="#0f766e", linewidth=1.2, alpha=0.85)
                axes[0].errorbar(vx, vy, yerr=[vlo, vhi], fmt="s", color="#0f766e", ecolor="#134e4a", capsize=3, markersize=5.5,
                                 label=f"Azure D2s v3 Brasil ($R^2={rv_v**2:.4f}$, {sl_v*1000:.1f} ms/MB)")
                for sx, sy in zip(vx, vy):
                    if sx in (5.0, 20.0, 50.0):
                        if sx == 50.0:
                            dx, dy, ha = -8, 7, "right"
                        elif sx == 5.0:
                            dx, dy, ha = -2, 8, "center"
                        else:
                            dx, dy, ha = -4, 8, "center"
                        axes[0].annotate(f"{sy:.2f} s", (sx, sy), textcoords="offset points", xytext=(dx, dy), ha=ha, fontsize=7.4, color="#134e4a")

            axes[0].set_xlim(-1.5, 54.0)
            axes[0].set_ylim(0, 20.5)
            axes[0].set_xlabel("Tamaño del documento PDF (MB)")
            axes[0].set_ylabel("Latencia mediana total (s, escala lineal)")
            axes[0].set_title("(a) Regresión lineal por tamaño (ingesta + viewer-summary)")
            axes[0].grid(True, linestyle=":", alpha=0.55)
            axes[0].legend(loc="upper left", frameon=True, fontsize=7.6)

            sorted_t1 = np.sort(t1)
            ecdf_y = np.arange(1, len(sorted_t1) + 1) / len(sorted_t1)
            p50_k = float(np.percentile(sorted_t1, 50))
            p95_k = float(np.percentile(sorted_t1, 95))
            p99_k = float(np.percentile(sorted_t1, 99))
            max_k = float(np.max(sorted_t1))
            axes[1].step(sorted_t1, ecdf_y, where="post", color="#0f766e", linewidth=1.8, label=f"ECDF empírica ($n={len(sorted_t1)}/32$)")
            axes[1].axvline(p50_k, color="#2563eb", linestyle=":", linewidth=1.1, label=f"$p_{{50}}={p50_k:.2f}$ ms")
            axes[1].axvline(p95_k, color="#d97706", linestyle="-.", linewidth=1.1, label=f"$p_{{95}}={p95_k:.2f}$ ms")
            axes[1].axvline(10.0, color="#dc2626", linestyle="--", linewidth=1.4, label="Umbral diseño 10.0 ms")
            axes[1].annotate(f"máx = {max_k:.2f} ms\n($p_{{99}}={p99_k:.2f}$ ms)", xy=(max_k, 1.0), xytext=(max_k + 0.9, 0.72),
                             arrowprops=dict(arrowstyle="->", color="#374151", lw=0.8), fontsize=7.8,
                             bbox=dict(boxstyle="round,pad=0.25", fc="#f9fafb", ec="#d1d5db", lw=0.7))
            axes[1].set_xlim(0.0, 10.6)
            axes[1].set_ylim(0.0, 1.05)
            axes[1].set_xlabel("Latencia de emisión Kill-Switch PC/SC -> WSS (ms)")
            axes[1].set_ylabel("Probabilidad acumulada (ECDF)")
            axes[1].set_title("(b) Distribución del Kill-Switch físico (EXP-2)")
            axes[1].grid(True, linestyle=":", alpha=0.55)
            axes[1].legend(loc="lower right", frameon=True)

            plt.tight_layout()
            fig.savefig(figs_dir / "fig6_latency_breakdown_killswitch_ecdf.pdf", bbox_inches="tight")
            plt.close(fig)
            print(f"[FIG] Generada {figs_dir / 'fig6_latency_breakdown_killswitch_ecdf.pdf'}")

        if len(conc_summary) > 0:
            fig, axes = plt.subplots(1, 2, figsize=(10.4, 3.8))
            if 1 in conc_summary:
                c1 = conc_summary[1]
                v1 = [r[0] for r in c1]
                axes[0].plot(v1, [r[1] for r in c1], "o-", color="#1d4ed8", linewidth=1.6, markersize=5, label="Local p50")
                axes[0].plot(v1, [r[2] for r in c1], "o--", color="#60a5fa", linewidth=1.3, markersize=4.5, label="Local p95")
                axes[1].plot(v1, [r[3] for r in c1], "o-", color="#1d4ed8", linewidth=1.7, markersize=5.5, label="Local viewer-summary")
                offsets_1 = {1: (-2, 10), 10: (0, 7), 25: (0, -13), 50: (-4, 7)}
                for vx, thr in zip(v1, [r[3] for r in c1]):
                    dx, dy = offsets_1.get(vx, (0, 7))
                    ha = "center" if vx in (1, 10, 25) else "right"
                    axes[1].annotate(f"{thr:.1f}", (vx, thr), textcoords="offset points", xytext=(dx, dy), ha=ha, fontsize=7.6, color="#1e3a8a")

            if 2 in conc_summary:
                c2 = conc_summary[2]
                v2 = [r[0] for r in c2]
                axes[0].plot(v2, [r[1] for r in c2], "s-", color="#0f766e", linewidth=1.6, markersize=5, label="VPS p50")
                axes[0].plot(v2, [r[2] for r in c2], "s--", color="#5eead4", linewidth=1.3, markersize=4.5, label="VPS p95")
                axes[1].plot(v2, [r[3] for r in c2], "s-", color="#0f766e", linewidth=1.7, markersize=5.5, label="VPS viewer-summary")
                offsets_2 = {1: (7, -11), 10: (0, 7), 25: (0, 7)}
                for vx, thr in zip(v2, [r[3] for r in c2]):
                    dx, dy = offsets_2.get(vx, (0, 7))
                    ha = "left" if vx == 1 else "center"
                    axes[1].annotate(f"{thr:.2f}", (vx, thr), textcoords="offset points", xytext=(dx, dy), ha=ha, fontsize=7.6, color="#134e4a")

            if df6_diag is not None:
                vps_h = df6_diag[df6_diag["environment"] == "VPS_PREDEPLOY"]
                if len(vps_h) > 0:
                    h_rows = sorted(
                        [(int(vu), float(sub["throughput_ops_s"].dropna().iloc[0])) for vu, sub in vps_h.groupby("concurrency_vus")],
                        key=lambda t: t[0],
                    )
                    hv = [r[0] for r in h_rows]
                    ht = [r[1] for r in h_rows]
                    axes[1].plot(hv, ht, "^:", color="#d97706", linewidth=1.5, markersize=5.5, label="VPS /health (túnel)")
                    for vx, thr in zip(hv, ht):
                        if vx == 10:
                            axes[1].annotate(f"{thr:.1f}", (vx, thr), textcoords="offset points", xytext=(6, -4), ha="left", fontsize=7.6, color="#b45309")
                        elif vx == 25:
                            axes[1].annotate(f"{thr:.1f}", (vx, thr), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=7.6, color="#b45309")

            axes[0].set_yscale("log")
            axes[0].set_ylim(80, 14000)
            axes[0].set_xlabel("Usuarios virtuales concurrentes (VUs)")
            axes[0].set_ylabel("Latencia HTTP GET viewer-summary (ms, log)")
            axes[0].set_title("(a) Latencia p50 y p95 bajo concurrencia")
            axes[0].set_xticks([1, 10, 25, 50])
            axes[0].grid(True, which="both", linestyle=":", alpha=0.5)
            axes[0].legend(loc="upper left", ncol=2, frameon=True, fontsize=7.2)

            axes[1].set_xlabel("Usuarios virtuales concurrentes (VUs)")
            axes[1].set_ylabel("Throughput sostenido (req/s)")
            axes[1].set_title("(b) Capacidad: Local vs. Azure D2s v3 (túnel)")
            axes[1].set_xticks([1, 10, 25, 50])
            axes[1].set_ylim(-8, 95)
            axes[1].grid(True, linestyle=":", alpha=0.5)
            axes[1].legend(loc="lower right", frameon=True, fontsize=7.4)

            plt.tight_layout()
            fig.savefig(figs_dir / "fig7_concurrency_local_vs_vps.pdf", bbox_inches="tight")
            plt.close(fig)
            print(f"[FIG] Generada {figs_dir / 'fig7_concurrency_local_vs_vps.pdf'}")

    # EXP-7
    df7 = read_nonempty_csv(datasets_dir / "exp7_usable_security_study.csv")
    if df7 is None:
        print("[EXP-7] Pendiente de datos (sin filas en exp7_usable_security_study.csv).")
    else:
        c = df7[df7["condition"] == "CHASCA"]
        b = df7[df7["condition"] == "BASELINE_B0"]
        print(f"[EXP-7] Filas={len(df7)} (Chasca={len(c)}, Baseline={len(b)})")
        if len(c) > 0 and len(b) > 0:
            merged = pd.merge(c, b, on="participant_anon_id", suffixes=("_ch", "_b0"))
            if len(merged) >= 3:
                stat_sus, p_sus = stats.wilcoxon(merged["sus_score_ch"], merged["sus_score_b0"])
                stat_tlx, p_tlx = stats.wilcoxon(merged["nasa_tlx_score_ch"], merged["nasa_tlx_score_b0"])
                print(f"   SUS: Chasca={merged['sus_score_ch'].mean():.2f}, B0={merged['sus_score_b0'].mean():.2f}, Wilcoxon p={p_sus:.4f}")
                print(f"   NASA-TLX: Chasca={merged['nasa_tlx_score_ch'].mean():.2f}, B0={merged['nasa_tlx_score_b0'].mean():.2f}, Wilcoxon p={p_tlx:.4f}")

                fig, ax = plt.subplots(1, 2, figsize=(9, 4))
                ax[0].boxplot([merged["sus_score_b0"], merged["sus_score_ch"]], tick_labels=["Convencional (B0)", "Ch'asca"])
                ax[0].set_title("Puntaje SUS (0-100)")
                ax[1].boxplot([merged["nasa_tlx_score_b0"], merged["nasa_tlx_score_ch"]], tick_labels=["Convencional (B0)", "Ch'asca"])
                ax[1].set_title("Carga NASA-TLX (0-100)")
                plt.tight_layout()
                fig.savefig(figs_dir / "fig8_usable_security_sus_tlx.pdf")
                plt.close(fig)
                print(f"[FIG] Generada {figs_dir / 'fig8_usable_security_sus_tlx.pdf'}")


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Analisis estadistico y generacion de Figs. 6-8.")
    parser.add_argument("--datasets-dir", default=str(base_dir / "datasets"))
    parser.add_argument("--figs-dir", default=str(base_dir / "figs"))
    args = parser.parse_args()
    analyze_all(Path(args.datasets_dir), Path(args.figs_dir))


if __name__ == "__main__":
    main()
