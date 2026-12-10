#!/usr/bin/env python3
"""
07b_plot_figs_en.py
Generates publication-grade English-labeled vector PDF figures in
protocolo_experimental/figs_en/ from the exact real CSV datasets of EXP-2, EXP-4, and EXP-6.
"""

from pathlib import Path
import numpy as np
import pandas as pd
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def bootstrap_median_ci(values: np.ndarray, n_boot: int = 2000, seed: int = 42) -> tuple[float, float, float]:
    rng = np.random.default_rng(seed)
    med = float(np.median(values))
    boots = np.median(rng.choice(values, size=(n_boot, len(values)), replace=True), axis=1)
    lo, hi = np.percentile(boots, [2.5, 97.5])
    return med, float(lo), float(hi)


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    ds = base_dir / "datasets"
    figs_en = base_dir / "figs_en"
    figs_en.mkdir(parents=True, exist_ok=True)

    plt.rcParams.update({
        "font.family": "serif",
        "font.size": 9,
        "axes.titlesize": 10,
        "axes.labelsize": 9,
        "xtick.labelsize": 8.2,
        "ytick.labelsize": 8.2,
        "legend.fontsize": 7.6,
    })

    # --- FIG 4 (EN): EXP-4 Ceremony Breakdown (warm strata, no n=1 cold-start distortion) ---
    bd = pd.read_csv(ds / "exp4_ceremony_latency_breakdown.csv")
    for col in ["t_pdfbox_prep_ms", "t_pkcs11_session_ms", "t_chip_rsa_sign_ms", "t_ocsp_crl_ms", "t_tsa_rfc3161_ms", "t_cms_dss_worm_ms", "t_total_ceremony_ms"]:
        bd[col] = pd.to_numeric(bd[col], errors="coerce")
    bd["t_pkcs11_open_ms"] = (bd["t_pkcs11_session_ms"] - bd["t_chip_rsa_sign_ms"]).clip(lower=0.0)
    warm_bd = bd.iloc[1:].copy()

    phases = [
        ("t_pdfbox_prep_ms", "PDFBox / Intent", "#64748b"),
        ("t_pkcs11_open_ms", "PKCS#11 Open", "#2563eb"),
        ("t_chip_rsa_sign_ms", "DNIe RSA Sign", "#1e3a8a"),
        ("t_ocsp_crl_ms", "OCSP / CRL", "#0d9488"),
        ("t_tsa_rfc3161_ms", "RFC 3161 TSA", "#d97706"),
        ("t_cms_dss_worm_ms", "CMS+DSS+WORM", "#7c3aed"),
    ]

    fig, axes = plt.subplots(1, 2, figsize=(10.4, 3.7), gridspec_kw={"width_ratios": [1.05, 1.25]})
    strata_vals = sorted(warm_bd["doc_size_mb"].dropna().unique())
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
    axes[0].set_yticklabels([f"{s:g} MB\n(warm)" for s in strata_vals])
    axes[0].set_ylim(-0.55, len(strata_vals) - 0.05 + 0.55)
    axes[0].set_xlim(0, max_total_ms * 1.32)
    axes[0].set_xlabel("Sum of per-stage medians excl. human wait (ms)")
    axes[0].set_title("(a) Warm-regime composition (cold start n=1 omitted)")
    axes[0].grid(True, axis="x", linestyle=":", alpha=0.55)
    axes[0].legend(loc="upper center", ncol=3, frameon=True, fontsize=6.9)

    box_data = [bd[col].dropna().to_numpy() for col, _, _ in phases]
    box_labels = ["PDFBox\n/Intent", "PKCS#11\nOpen", "DNIe\nRSA Sign", "OCSP\n/CRL", "RFC 3161\nTSA", "CMS+DSS\n+WORM"]
    bp = axes[1].boxplot(
        box_data, tick_labels=box_labels, patch_artist=True, showfliers=True,
        flierprops=dict(marker="o", markersize=3.5, markerfacecolor="#dc2626", markeredgecolor="#dc2626", alpha=0.75),
        medianprops=dict(color="#111827", linewidth=1.3),
    )
    for patch, (_, _, clr) in zip(bp["boxes"], phases):
        patch.set_facecolor(clr)
        patch.set_alpha(0.75)
    for idx_p, arr in enumerate(box_data, start=1):
        med_v = float(np.median(arr))
        if idx_p in (2, 3, 5):
            axes[1].text(idx_p, float(np.percentile(arr, 25)) * 0.70, f"{med_v:.0f}", ha="center", va="top", fontsize=7.2, fontweight="bold", color="#1f2937")
        else:
            axes[1].text(idx_p, float(np.percentile(arr, 75)) * 1.36, f"{med_v:.0f}", ha="center", va="bottom", fontsize=7.2, fontweight="bold", color="#1f2937")
    axes[1].set_yscale("log")
    axes[1].set_ylim(2, 6500)
    axes[1].set_ylabel("Per-stage latency (ms, log scale)")
    axes[1].set_title(f"(b) Per-stage dispersion on physical DNIe 3.0 (n={len(bd)})")
    axes[1].grid(True, which="major", axis="y", linestyle=":", alpha=0.55)
    plt.tight_layout()
    fig.savefig(figs_en / "fig3_exp4_ceremony_breakdown_en.pdf", bbox_inches="tight")
    plt.close(fig)
    print("[OK] fig3_exp4_ceremony_breakdown_en.pdf")

    # --- FIG 5 (EN): EXP-6 Scaling & EXP-2 Kill-Switch ECDF ---
    df2 = pd.read_csv(ds / "exp2_killswitch_latency.csv")
    t1 = pd.to_numeric(df2["t1_killagent_emit_ms"], errors="coerce").dropna().to_numpy()

    df6 = pd.read_csv(ds / "exp6_jvm_e2e_benchmarks.csv")
    warm = df6[df6["is_warmup"].astype(str).str.upper() != "TRUE"].copy()
    warm["t_total_e2e_ms"] = pd.to_numeric(warm["t_total_e2e_ms"], errors="coerce")
    warm["doc_size_mb"] = pd.to_numeric(warm["doc_size_mb"], errors="coerce")
    warm["jvm_invocation"] = pd.to_numeric(warm["jvm_invocation"], errors="coerce")

    scale_df = warm[warm["benchmark_block"] == "UPLOAD_VIEWER_SCALING"].copy()
    scale_summary: dict[int, list[tuple[float, float, float, float]]] = {}
    for jvm_id, env_df in scale_df.groupby("jvm_invocation"):
        sz_rows = []
        for sz, sub in env_df.groupby("doc_size_mb"):
            vals = sub["t_total_e2e_ms"].dropna().to_numpy()
            m, lo, hi = bootstrap_median_ci(vals)
            sz_rows.append((float(sz), m, lo, hi))
        scale_summary[int(jvm_id)] = sorted(sz_rows, key=lambda r: r[0])

    fig, axes = plt.subplots(1, 2, figsize=(10.4, 3.8))
    loc_rows = scale_summary[1]
    vps_rows = scale_summary[2]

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
            xy = (0, -16) if sx == 50.0 else (7, -11)
            ha = "center" if sx == 50.0 else "left"
            axes[0].annotate(f"{sy:.2f} s", (sx, sy), textcoords="offset points", xytext=xy, ha=ha, fontsize=7.4, color="#1e3a8a")

    vx = np.array([r[0] for r in vps_rows])
    vy = np.array([r[1] / 1000.0 for r in vps_rows])
    vlo = np.array([max(0.0, r[1] - r[2]) / 1000.0 for r in vps_rows])
    vhi = np.array([max(0.0, r[3] - r[1]) / 1000.0 for r in vps_rows])
    sl_v, ic_v, rv_v, _, _ = stats.linregress(vx, vy)
    axes[0].plot(x_fit, sl_v * x_fit + ic_v, "-", color="#0f766e", linewidth=1.2, alpha=0.85)
    axes[0].errorbar(vx, vy, yerr=[vlo, vhi], fmt="s", color="#0f766e", ecolor="#134e4a", capsize=3, markersize=5.5,
                     label=f"Azure D2s v3 Brazil ($R^2={rv_v**2:.4f}$, {sl_v*1000:.1f} ms/MB)")
    for sx, sy in zip(vx, vy):
        if sx in (5.0, 20.0, 50.0):
            dx, dy, ha = (-8, 7, "right") if sx == 50.0 else (-3, 8, "center")
            axes[0].annotate(f"{sy:.2f} s", (sx, sy), textcoords="offset points", xytext=(dx, dy), ha=ha, fontsize=7.4, color="#134e4a")

    axes[0].set_xlim(-1.5, 54.0)
    axes[0].set_ylim(0, 20.5)
    axes[0].set_xlabel("PDF document size (MB)")
    axes[0].set_ylabel("Total median latency (s, linear scale)")
    axes[0].set_title("(a) Linear scaling by file size (ingest + viewer-summary)")
    axes[0].grid(True, linestyle=":", alpha=0.55)
    axes[0].legend(loc="upper left", frameon=True, fontsize=7.6)

    sorted_t1 = np.sort(t1)
    ecdf_y = np.arange(1, len(sorted_t1) + 1) / len(sorted_t1)
    p50_k, p95_k, p99_k, max_k = [float(np.percentile(sorted_t1, q)) for q in (50, 95, 99, 100)]
    axes[1].step(sorted_t1, ecdf_y, where="post", color="#0f766e", linewidth=1.8, label=f"Empirical ECDF ($n={len(sorted_t1)}/32$)")
    axes[1].axvline(p50_k, color="#2563eb", linestyle=":", linewidth=1.1, label=f"$p_{{50}}={p50_k:.2f}$ ms")
    axes[1].axvline(p95_k, color="#d97706", linestyle="-.", linewidth=1.1, label=f"$p_{{95}}={p95_k:.2f}$ ms")
    axes[1].axvline(10.0, color="#dc2626", linestyle="--", linewidth=1.4, label="Design target 10.0 ms")
    axes[1].annotate(
        f"max = {max_k:.2f} ms\n($p_{{99}}={p99_k:.2f}$ ms)", xy=(max_k, 1.0), xytext=(max_k + 0.9, 0.72),
        arrowprops=dict(arrowstyle="->", color="#374151", lw=0.8), fontsize=7.8,
        bbox=dict(boxstyle="round,pad=0.25", fc="#f9fafb", ec="#d1d5db", lw=0.7),
    )
    axes[1].set_xlim(0.0, 10.6)
    axes[1].set_ylim(0.0, 1.05)
    axes[1].set_xlabel("PC/SC -> WSS Kill-Switch emission latency (ms)")
    axes[1].set_ylabel("Cumulative probability (ECDF)")
    axes[1].set_title("(b) Physical Kill-Switch latency distribution (EXP-2)")
    axes[1].grid(True, linestyle=":", alpha=0.55)
    axes[1].legend(loc="lower right", frameon=True)
    plt.tight_layout()
    fig.savefig(figs_en / "fig6_latency_breakdown_killswitch_ecdf_en.pdf", bbox_inches="tight")
    plt.close(fig)
    print("[OK] fig6_latency_breakdown_killswitch_ecdf_en.pdf")

    # --- FIG 6 (EN): EXP-6 Concurrency Local vs Azure VPS ---
    conc_df = warm[warm["benchmark_block"] == "CONCURRENCY_READ"].copy()
    conc_df["concurrency_vus"] = pd.to_numeric(conc_df["concurrency_vus"], errors="coerce")
    conc_df["throughput_ops_s"] = pd.to_numeric(conc_df["throughput_ops_s"], errors="coerce")
    conc_summary: dict[int, list[tuple[int, float, float, float]]] = {}
    for jvm_id, env_df in conc_df.groupby("jvm_invocation"):
        c_rows = []
        for vus, sub in env_df.groupby("concurrency_vus"):
            vals = sub["t_total_e2e_ms"].dropna().to_numpy()
            thr = float(sub["throughput_ops_s"].dropna().iloc[0])
            c_rows.append((int(vus), float(np.percentile(vals, 50)), float(np.percentile(vals, 95)), thr))
        conc_summary[int(jvm_id)] = sorted(c_rows, key=lambda r: r[0])

    df6_diag = pd.read_csv(ds / "exp6_tunnel_vs_compute_diag.csv")
    df6_diag["throughput_ops_s"] = pd.to_numeric(df6_diag["throughput_ops_s"], errors="coerce")
    vps_h = df6_diag[df6_diag["environment"] == "VPS_PREDEPLOY"].groupby("concurrency_vus")["throughput_ops_s"].first().reset_index()

    fig, axes = plt.subplots(1, 2, figsize=(10.4, 3.8))
    c1, c2 = conc_summary[1], conc_summary[2]
    v1, v2 = [r[0] for r in c1], [r[0] for r in c2]
    axes[0].plot(v1, [r[1] for r in c1], "o-", color="#1d4ed8", linewidth=1.6, markersize=5, label="Local $p_{50}$")
    axes[0].plot(v1, [r[2] for r in c1], "o--", color="#60a5fa", linewidth=1.3, markersize=4.5, label="Local $p_{95}$")
    axes[0].plot(v2, [r[1] for r in c2], "s-", color="#0f766e", linewidth=1.6, markersize=5, label="Azure D2s v3 $p_{50}$")
    axes[0].plot(v2, [r[2] for r in c2], "s--", color="#5eead4", linewidth=1.3, markersize=4.5, label="Azure D2s v3 $p_{95}$")
    axes[0].set_xlabel("Concurrent virtual users (VUs)")
    axes[0].set_ylabel("Latency (ms)")
    axes[0].set_title("(a) HTTP latency on GET /viewer-summary (1 MB)")
    axes[0].grid(True, linestyle=":", alpha=0.55)
    axes[0].legend(loc="upper left", frameon=True)

    axes[1].plot(v1, [r[3] for r in c1], "o-", color="#1d4ed8", linewidth=1.7, markersize=5.5, label="Local viewer-summary")
    axes[1].plot(v2, [r[3] for r in c2], "s-", color="#0f766e", linewidth=1.7, markersize=5.5, label="Azure D2s v3 viewer-summary")
    axes[1].plot(vps_h["concurrency_vus"], vps_h["throughput_ops_s"], "^--", color="#d97706", linewidth=1.5, markersize=5.5, label="Azure /health (tunnel baseline)")
    axes[1].set_xlabel("Concurrent virtual users (VUs)")
    axes[1].set_ylabel("Sustained throughput (req/s)")
    axes[1].set_title("(b) Throughput: compute saturation vs. Cloudflare Tunnel")
    axes[1].grid(True, linestyle=":", alpha=0.55)
    axes[1].legend(loc="upper left", frameon=True)
    plt.tight_layout()
    fig.savefig(figs_en / "fig7_concurrency_local_vs_vps_en.pdf", bbox_inches="tight")
    plt.close(fig)
    print("[OK] fig7_concurrency_local_vs_vps_en.pdf")


if __name__ == "__main__":
    main()
