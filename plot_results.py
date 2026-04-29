#!/usr/bin/env python3
"""
Generate publication-quality figures from TALOS benchmark results.
Supports Redis, SQLite, and LlamaCpp workloads with state sizes up to 16GB.
"""
import csv
import json
import sys
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np

RESULTS_DIR = Path(__file__).parent / "results"
FIGURES_DIR = Path(__file__).parent.parent / "figures"

plt.rcParams.update({
    'font.size': 14,
    'font.family': 'serif',
    'axes.labelsize': 15,
    'xtick.labelsize': 13,
    'ytick.labelsize': 13,
    'legend.fontsize': 12,
    'figure.figsize': (7, 4),
    'figure.dpi': 300,
})

WORKLOAD_STYLE = {
    "Redis":    {"marker": "o", "color": "#1f77b4"},
    "SQLite":   {"marker": "s", "color": "#ff7f0e"},
    "LlamaCpp": {"marker": "^", "color": "#2ca02c"},
}

# Only plot sizes >= 100MB
MIN_PLOT_BYTES = 100 * 1024**2


CSV_WORKLOADS = {
    "redis":    "Redis",
    "sqlite":   "SQLite",
    "llamacpp": "LlamaCpp",
}


def load_results():
    """Load results from per-workload CSVs; fall back to benchmark_results.json."""
    results = {}
    for prefix, wl_name in CSV_WORKLOADS.items():
        scalability_csv = RESULTS_DIR / f"{prefix}_scalability.csv"
        phases_csv = RESULTS_DIR / f"{prefix}_phases.csv"
        if not scalability_csv.exists():
            continue
        wl = {}
        # Load scalability (total + nopox totals)
        with open(scalability_csv) as f:
            for row in csv.DictReader(f):
                sz = row["state_size"]
                wl.setdefault(sz, {"actual_bytes": int(row["actual_bytes"]),
                                   "full": {}, "nopox": {}})
                wl[sz]["full"]["total"] = {"mean": float(row["total_mean_ms"]),
                                           "std":  float(row["total_std_ms"])}
                wl[sz]["nopox"]["total"] = {"mean": float(row["nopox_mean_ms"]),
                                            "std":  float(row["nopox_std_ms"])}
        # Load per-phase data
        if phases_csv.exists():
            with open(phases_csv) as f:
                for row in csv.DictReader(f):
                    sz = row["state_size"]
                    if sz not in wl:
                        continue
                    phase = row["phase"]
                    wl[sz]["full"][phase] = {"mean": float(row["mean_ms"]),
                                             "std":  float(row["std_ms"])}
        if wl:
            results[wl_name] = wl

    if results:
        return results

    # Fallback: JSON
    p = RESULTS_DIR / "benchmark_results.json"
    if not p.exists():
        print(f"No results found at {p} and no CSV files present.")
        sys.exit(1)
    with open(p) as f:
        return json.load(f)


def _size_bytes_to_label(b):
    if b >= 1024**3:
        return f"{b / 1024**3:.0f}GB"
    elif b >= 1024**2:
        return f"{b / 1024**2:.0f}MB"
    elif b >= 1024:
        return f"{b / 1024:.0f}KB"
    return f"{b}B"


def plot_scalability(results):
    """Plot total migration latency vs volatile state size (log-log), >= 100MB, in seconds."""
    fig, ax = plt.subplots()

    for wl_name, res in results.items():
        style = WORKLOAD_STYLE.get(wl_name, {"marker": "D", "color": "gray"})
        sizes_bytes = []
        full_means = []
        full_stds = []
        nopox_means = []
        nopox_stds = []

        for sz_label, data in res.items():
            ab = data["actual_bytes"]
            if ab < MIN_PLOT_BYTES:
                continue
            sizes_bytes.append(ab)
            full_means.append(data["full"]["total"]["mean"] / 1000.0)
            full_stds.append(data["full"]["total"]["std"] / 1000.0)
            nopox_means.append(data["nopox"]["total"]["mean"] / 1000.0)
            nopox_stds.append(data["nopox"]["total"]["std"] / 1000.0)

        sizes_gb = [b / (1024**3) for b in sizes_bytes]

        ax.errorbar(sizes_gb, full_means, yerr=full_stds,
                     marker=style["marker"], color=style["color"],
                     capsize=3, linewidth=1.5, markersize=6,
                     label=f"{wl_name} (TALOS)")
        ax.errorbar(sizes_gb, nopox_means, yerr=nopox_stds,
                     marker=style["marker"], color=style["color"],
                     capsize=3, linewidth=1.5, linestyle='--', alpha=0.6,
                     markersize=6,
                     label=f"{wl_name} (TALOS$-$PoX)")

    ax.set_xscale('log')
    ax.set_yscale('log')
    ax.set_xlabel('Volatile State Size (GB)')
    ax.set_ylabel('Migration Latency (s)')
    ax.legend(loc='upper left', fontsize=12, ncol=2)
    ax.grid(True, alpha=0.3, which='both')
    ax.set_title('Migration Latency vs. Volatile State Size')

    fig.tight_layout()
    out = FIGURES_DIR / "scalability.pdf"
    fig.savefig(out)
    print(f"  Saved: {out}")
    fig.savefig(FIGURES_DIR / "scalability.png")
    plt.close(fig)


def plot_phase_breakdown(results):
    """Stacked bar chart of per-phase latency at largest state size, in seconds."""
    phases = [
        ("verify_tmn", "Verify TMN"),
        ("extract_app_state", "Extract State"),
        ("mask_state", "Mask State"),
        ("verify_smn", "Verify SMN"),
        ("unmask_state", "UnMask State"),
        ("dump_app_state", "Dump State"),
        ("sc_cfi", "SC-CFI"),
        ("elf_conf", "ELF Conf"),
        ("verification", "Verification"),
    ]

    workloads = list(results.keys())
    fig, ax = plt.subplots()

    x = np.arange(len(workloads))
    width = 0.35
    bottom_full = np.zeros(len(workloads))

    colors = plt.cm.Set3(np.linspace(0, 1, len(phases)))

    for idx, (key, label) in enumerate(phases):
        full_vals = []
        for wl in workloads:
            last_sz = list(results[wl].keys())[-1]
            d = results[wl][last_sz]
            fv = d["full"].get(key, {}).get("mean", 0) / 1000.0
            full_vals.append(fv)

        full_vals = np.array(full_vals)
        ax.bar(x, full_vals, width, bottom=bottom_full,
               label=label, color=colors[idx])
        bottom_full += full_vals

    ax.set_ylabel('Latency (s)')
    ax.set_xticks(x)
    ax.set_xticklabels(workloads)
    ax.legend(loc='upper right', ncol=2, fontsize=12)
    ax.set_title('Per-Phase Breakdown (16 GB State)')

    fig.tight_layout()
    out = FIGURES_DIR / "phase_breakdown.pdf"
    fig.savefig(out)
    print(f"  Saved: {out}")
    fig.savefig(FIGURES_DIR / "phase_breakdown.png")
    plt.close(fig)


def plot_ablation_bar(results):
    """Grouped bar chart: TALOS Full vs TALOS-PoX for each workload, >= 100MB, in seconds."""
    fig, ax = plt.subplots(figsize=(10, 5))

    workloads = list(results.keys())
    # Filter to sizes >= 100MB
    all_sizes = [sz for sz in results[workloads[0]].keys()
                 if results[workloads[0]][sz]["actual_bytes"] >= MIN_PLOT_BYTES]

    x = np.arange(len(all_sizes))
    n_wl = len(workloads)
    total_width = 0.8
    bar_width = total_width / (n_wl * 2)

    for wi, wl in enumerate(workloads):
        style = WORKLOAD_STYLE.get(wl, {"color": "gray"})
        full_means = [results[wl].get(sz, {}).get("full", {}).get(
            "total", {}).get("mean", 0) / 1000.0 for sz in all_sizes]
        nopox_means = [results[wl].get(sz, {}).get("nopox", {}).get(
            "total", {}).get("mean", 0) / 1000.0 for sz in all_sizes]

        offset_full = (wi * 2) * bar_width - total_width / 2
        offset_nopox = (wi * 2 + 1) * bar_width - total_width / 2

        ax.bar(x + offset_full, full_means, bar_width,
               label=f"{wl} (Full)", color=style["color"])
        ax.bar(x + offset_nopox, nopox_means, bar_width,
               label=f"{wl} ($-$PoX)", color=style["color"], alpha=0.5)

    ax.set_ylabel('Migration Latency (s)')
    ax.set_xlabel('Volatile State Size')
    ax.set_xticks(x)
    ax.set_xticklabels(all_sizes, rotation=45, ha='right')
    ax.legend(fontsize=12, ncol=3)
    ax.grid(True, alpha=0.3, axis='y')
    ax.set_title('Ablation: TALOS Full vs. TALOS without PoX')

    fig.tight_layout()
    out = FIGURES_DIR / "ablation.pdf"
    fig.savefig(out)
    print(f"  Saved: {out}")
    fig.savefig(FIGURES_DIR / "ablation.png")
    plt.close(fig)


def plot_pox_fraction(results):
    """Line plot showing PoX overhead percentage vs state size, >= 100MB."""
    fig, ax = plt.subplots()

    for wl_name, res in results.items():
        style = WORKLOAD_STYLE.get(wl_name, {"marker": "D", "color": "gray"})
        sizes_gb = []
        pox_pcts = []
        for sz_label, data in res.items():
            ab = data["actual_bytes"]
            if ab < MIN_PLOT_BYTES:
                continue
            fm = data["full"].get("total", {}).get("mean", 0)
            nm = data["nopox"].get("total", {}).get("mean", 0)
            if fm > 0:
                pox_pct = (fm - nm) / fm * 100
                sizes_gb.append(ab / (1024**3))
                pox_pcts.append(pox_pct)

        ax.plot(sizes_gb, pox_pcts, marker=style["marker"],
                color=style["color"], linewidth=1.5, label=wl_name)

    ax.set_xscale('log')
    ax.set_xlabel('Volatile State Size (GB)')
    ax.set_ylabel('PoX Overhead (%)')
    ax.legend()
    ax.grid(True, alpha=0.3)
    ax.set_title('PoX Verification Overhead vs. State Size')
    ax.set_ylim(-5, 15)

    fig.tight_layout()
    out = FIGURES_DIR / "pox_overhead.pdf"
    fig.savefig(out)
    print(f"  Saved: {out}")
    fig.savefig(FIGURES_DIR / "pox_overhead.png")
    plt.close(fig)


def main():
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    results = load_results()
    print("Generating figures...")
    plot_scalability(results)
    plot_phase_breakdown(results)
    plot_ablation_bar(results)
    plot_pox_fraction(results)
    print("Done.")


if __name__ == "__main__":
    main()
