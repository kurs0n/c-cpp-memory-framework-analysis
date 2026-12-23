"""Generate titleless, publication-grade figures for the LaTeX paper."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from runner.framework.analysis.recommender import recommend_tools_from_summary

PAPER_DIR = Path(__file__).resolve().parent
IMG_DIR = PAPER_DIR / "img"

DATASETS: dict[str, Path] = {
    "CWE-416": REPO_ROOT / "results" / "analysis" / "summary.json",
    "CWE-121": REPO_ROOT / "cwe121" / "analysis" / "summary.json",
    "CWE-122": REPO_ROOT / "cwe122" / "summary.json",
}

TOOL_DISPLAY: dict[str, str] = {
    "asan": "ASan",
    "valgrind": "Valgrind",
    "ubsan": "UBSan",
    "clang-tidy": "Clang-Tidy",
    "cppcheck": "Cppcheck",
    "native": "Native",
}

TOOL_ORDER = ["asan", "valgrind", "ubsan", "clang-tidy", "cppcheck", "native"]
DYNAMIC_ORDER = ["asan", "ubsan", "valgrind"]


def configure_style() -> None:
    """Apply clean publication-grade Matplotlib styling without titles."""
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["DejaVu Serif", "Times New Roman", "serif"],
            "font.size": 10,
            "axes.labelsize": 10.5,
            "xtick.labelsize": 9.5,
            "ytick.labelsize": 9.5,
            "legend.fontsize": 9.5,
            "axes.edgecolor": "#333333",
            "axes.linewidth": 0.8,
            "grid.color": "#CCCCCC",
            "grid.linewidth": 0.6,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.dpi": 300,
            "savefig.bbox": "tight",
            "savefig.pad_inches": 0.05,
        }
    )


def display_tool(name: str) -> str:
    return TOOL_DISPLAY.get(name, name)


def plot_single_cwe_recommendation(
    summary: dict[str, Any], output_file: Path, profile: str = "balanced"
) -> None:
    """Horizontal bar chart of recommendation ranking for a single CWE (no title)."""
    report = recommend_tools_from_summary(summary, profile=profile)
    rec = next(iter(report["by_cwe"].values()))
    ranking = rec.get("ranking", [])
    if not ranking:
        return

    ordered = list(reversed(ranking))
    labels = [
        f"{display_tool(entry['tool_name'])}\n({entry['tool_type']})"
        for entry in ordered
    ]
    scores = [
        entry["composite_score"] if entry["composite_score"] is not None else 0.0
        for entry in ordered
    ]
    winner = rec.get("recommended_tool")
    colors = [
        "#1B7F5C"
        if entry["tool_name"] == winner and entry["viable"]
        else ("#3B82F6" if entry["viable"] else "#9CA3AF")
        for entry in ordered
    ]

    fig, ax = plt.subplots(figsize=(8.4, 3.8))
    bars = ax.barh(
        range(len(ordered)),
        scores,
        height=0.66,
        color=colors,
        edgecolor="#1F2937",
        linewidth=0.8,
    )
    ax.set_yticks(range(len(ordered)), labels=labels)
    ax.set_xlim(0, 1.50)
    ax.set_xticks([0.0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.set_xlabel("Composite recommendation score (0–1)")
    ax.grid(axis="x", alpha=0.45, linestyle="--")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["bottom"].set_bounds(0, 1.0)

    for bar, entry in zip(bars, ordered):
        score_val = entry["composite_score"]
        f1_val = entry["f1_score"]
        slowdown = entry["runtime_slowdown_factor"]
        score_txt = f"{score_val:.3f}" if score_val is not None else "N/A"
        f1_txt = f"F1={f1_val:.1%}" if f1_val is not None else "F1=N/A"
        if entry["tool_type"] == "static":
            cost_txt = "0% runtime"
        elif slowdown is not None:
            cost_txt = f"{slowdown:.2f}x"
        else:
            cost_txt = "cost N/A"
        is_winner = entry["tool_name"] == winner and entry["viable"]
        badge = " [Best]" if is_winner else ""
        ax.text(
            bar.get_width() + 0.018,
            bar.get_y() + bar.get_height() / 2,
            f"{score_txt} ({f1_txt}, {cost_txt}){badge}",
            va="center",
            ha="left",
            fontsize=9,
            fontweight="bold" if is_winner else "normal",
            color="#111827",
        )

    fig.tight_layout()
    fig.savefig(output_file)
    plt.close(fig)


def plot_cross_cwe_profiles(
    summaries: dict[str, dict[str, Any]], output_file: Path
) -> None:
    """Three-panel paradigm-separated recommendation comparison across CWEs (no figure title)."""
    dynamic_scenarios = [
        ("Balanced ($F_1$)", {"profile": "balanced", "tool_type": "dynamic"}, "#2563EB"),
        ("Security ($F_2$)", {"profile": "security", "tool_type": "dynamic"}, "#1B7F5C"),
        (
            "Dynamic budget $\\leq 2\\times$",
            {"profile": "balanced", "tool_type": "dynamic", "max_slowdown": 2.0},
            "#D97706",
        ),
    ]
    static_scenarios = [
        ("Balanced ($F_1$)", {"profile": "balanced", "tool_type": "static"}, "#2563EB"),
        ("Security ($F_2$)", {"profile": "security", "tool_type": "static"}, "#1B7F5C"),
    ]
    dynamic_tools = ["asan", "valgrind", "ubsan"]
    static_tools = ["clang-tidy", "cppcheck"]
    all_tools = dynamic_tools + static_tools
    cwe_names = ["CWE-416", "CWE-121", "CWE-122"]

    # Slightly extra vertical gap between dynamic (0, 1, 2) and static (3.45, 4.45)
    y_dyn = np.array([0.0, 1.0, 2.0])
    y_stat = np.array([3.45, 4.45])
    y_all = np.concatenate([y_dyn, y_stat])
    bar_h = 0.25

    fig, axes = plt.subplots(1, 3, figsize=(11.2, 4.1), sharey=True)

    for ax, cwe in zip(axes, cwe_names):
        summary = summaries[cwe]

        # Plot dynamic tools (3 profiles)
        for idx, (label, kwargs, color) in enumerate(dynamic_scenarios):
            report = recommend_tools_from_summary(summary, **kwargs)
            rec = next(iter(report["by_cwe"].values()))
            winner = rec["recommended_tool"]
            by_tool = {entry["tool_name"]: entry for entry in rec["ranking"]}

            vals = []
            viable_flags = []
            for tool in dynamic_tools:
                entry = by_tool.get(tool)
                if entry is not None and entry["viable"] and entry["composite_score"] is not None:
                    vals.append(float(entry["composite_score"]))
                    viable_flags.append(True)
                else:
                    vals.append(0.0)
                    viable_flags.append(False)

            offsets = y_dyn + (idx - 1) * bar_h
            bars = ax.barh(
                offsets,
                vals,
                height=bar_h,
                color=color,
                edgecolor="#1F2937",
                linewidth=0.6,
                label=label,
            )
            for bar, tool, val, is_viable in zip(bars, dynamic_tools, vals, viable_flags):
                if is_viable and tool == winner:
                    ax.text(
                        val + 0.02,
                        bar.get_y() + bar.get_height() / 2,
                        f"{val:.3f}*",
                        va="center",
                        ha="left",
                        fontsize=7.8,
                        fontweight="bold",
                        color="#111827",
                    )

        # Plot static tools (2 profiles: runtime budget does not apply)
        for idx, (_, kwargs, color) in enumerate(static_scenarios):
            report = recommend_tools_from_summary(summary, **kwargs)
            rec = next(iter(report["by_cwe"].values()))
            winner = rec["recommended_tool"]
            by_tool = {entry["tool_name"]: entry for entry in rec["ranking"]}

            vals = []
            viable_flags = []
            for tool in static_tools:
                entry = by_tool.get(tool)
                if entry is not None and entry["viable"] and entry["composite_score"] is not None:
                    vals.append(float(entry["composite_score"]))
                    viable_flags.append(True)
                else:
                    vals.append(0.0)
                    viable_flags.append(False)

            offsets = y_stat + (idx - 0.5) * bar_h
            bars = ax.barh(
                offsets,
                vals,
                height=bar_h,
                color=color,
                edgecolor="#1F2937",
                linewidth=0.6,
            )
            for bar, tool, val, is_viable in zip(bars, static_tools, vals, viable_flags):
                if is_viable and tool == winner:
                    ax.text(
                        val + 0.02,
                        bar.get_y() + bar.get_height() / 2,
                        f"{val:.3f}*",
                        va="center",
                        ha="left",
                        fontsize=7.8,
                        fontweight="bold",
                        color="#111827",
                    )

        ax.axhline(2.72, color="#6B7280", linestyle="--", linewidth=0.9)
        ax.text(
            1.14,
            2.58,
            "Dynamic",
            ha="right",
            va="bottom",
            fontsize=8.0,
            style="italic",
            color="#4B5563",
        )
        ax.text(
            1.14,
            2.88,
            "Static",
            ha="right",
            va="top",
            fontsize=8.0,
            style="italic",
            color="#4B5563",
        )

        ax_idx = list(axes).index(ax)
        if ax_idx == 0:
            ax.set_yticks(y_all, labels=[display_tool(t) for t in all_tools])
        else:
            ax.set_yticks(y_all, labels=[""] * len(all_tools))
        ax.invert_yaxis()
        ax.set_xlim(0, 1.18)
        ax.set_xticks([0.0, 0.25, 0.50, 0.75, 1.00])
        ax.set_xlabel(f"{cwe} score")
        ax.grid(axis="x", alpha=0.4, linestyle="--")
        ax.set_axisbelow(True)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["bottom"].set_bounds(0, 1.0)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="upper center",
        ncol=3,
        frameon=False,
        bbox_to_anchor=(0.5, 1.03),
    )
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    fig.savefig(output_file)
    plt.close(fig)


def plot_wall_clock_boxplot(summary: dict[str, Any], output_file: Path) -> None:
    """Paired wall-clock slowdown boxplot by tool and flavor on log scale (no title)."""
    labels: list[str] = []
    values_by_group: list[list[float]] = []
    flavors_order = ["bad", "good"]

    for flavor in flavors_order:
        flavor_summary = summary["overhead_vs_native"]["by_flavor"].get(flavor, {})
        by_tool = flavor_summary.get("wall_clock_time_s", {}).get("by_tool", {})
        for tool in DYNAMIC_ORDER:
            tool_summary = by_tool.get(tool)
            if not tool_summary:
                continue
            values = [
                float(tc["slowdown_factor"])
                for tc in tool_summary.get("testcase_estimates", [])
                if tc.get("slowdown_factor") is not None and tc["slowdown_factor"] > 0
            ]
            if values:
                labels.append(f"{display_tool(tool)}\n({flavor})")
                values_by_group.append(values)

    fig, ax = plt.subplots(figsize=(8.6, 3.9))
    bp = ax.boxplot(
        values_by_group,
        patch_artist=True,
        showfliers=True,
        widths=0.52,
        flierprops={
            "marker": "o",
            "markersize": 3.5,
            "markerfacecolor": "none",
            "markeredgecolor": "#4B5563",
            "alpha": 0.65,
        },
        medianprops={"color": "#DC2626", "linewidth": 1.6},
        whiskerprops={"color": "#374151", "linewidth": 1.0},
        capprops={"color": "#374151", "linewidth": 1.0},
    )
    box_colors = ["#BFDBFE", "#FDE68A", "#C7D2FE", "#DBEAFE", "#FEF3C7", "#E0E7FF"]
    for patch, color in zip(bp["boxes"], box_colors):
        patch.set_facecolor(color)
        patch.set_edgecolor("#1F2937")
        patch.set_linewidth(0.9)

    ax.set_xticks(range(1, len(labels) + 1), labels=labels)
    ax.set_yscale("log")
    ax.set_ylabel("Median per-testcase slowdown vs. native (×)")
    ax.axhline(1.0, color="#6B7280", linestyle=":", linewidth=0.9)
    ax.grid(axis="y", alpha=0.4, linestyle="--")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.tight_layout()
    fig.savefig(output_file)
    plt.close(fig)


def plot_repeatability(summary: dict[str, Any], output_file: Path) -> None:
    """Within-testcase repeatability (mean CV% with 95% bootstrap CI, no title)."""
    ordered_pairs: list[tuple[str, dict[str, Any]]] = []
    for flavor in ("bad", "good"):
        flavor_tools = summary["by_flavor"].get(flavor, {}).get("by_tool", {})
        for tool in TOOL_ORDER:
            if tool in flavor_tools:
                ordered_pairs.append((f"{display_tool(tool)}\n({flavor})", flavor_tools[tool]))

    labels = [label for label, _ in ordered_pairs]
    positions = np.arange(len(labels))
    width = 0.36

    metrics_to_plot = (
        ("wall_clock_time_s", "Wall-clock time", "#2563EB"),
        ("peak_rss_kb", "Peak RSS", "#EA580C"),
    )

    fig, ax = plt.subplots(figsize=(10.4, 3.8))
    for metric_index, (metric, legend_label, color) in enumerate(metrics_to_plot):
        means = []
        lower_err = []
        upper_err = []
        for _, tool_summary in ordered_pairs:
            stats = tool_summary["performance"][metric]["within_case_repeatability"][
                "coefficient_of_variation_percent"
            ]
            avg = stats["average"]
            ci = stats["confidence_interval"]
            means.append(avg if avg is not None else 0.0)
            if avg is None or ci is None:
                lower_err.append(0.0)
                upper_err.append(0.0)
            else:
                lower_err.append(max(0.0, avg - ci["lower"]))
                upper_err.append(max(0.0, ci["upper"] - avg))

        offsets = positions + (metric_index - 0.5) * width
        ax.bar(
            offsets,
            means,
            width,
            yerr=[lower_err, upper_err],
            capsize=2.5,
            error_kw={"elinewidth": 0.9, "ecolor": "#1F2937"},
            color=color,
            edgecolor="#1F2937",
            linewidth=0.6,
            label=legend_label,
        )

    ax.set_xticks(positions, labels=labels)
    ax.tick_params(axis="x", labelsize=8.5)
    ax.set_ylabel("Mean per-testcase CV (%)")
    ax.set_ylim(bottom=0)
    ax.legend(loc="upper right", frameon=True, facecolor="white", edgecolor="#D1D5DB")
    ax.grid(axis="y", alpha=0.4, linestyle="--")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.tight_layout()
    fig.savefig(output_file)
    plt.close(fig)


def plot_confusion_matrices(summary: dict[str, Any], output_file: Path) -> None:
    """2x3 grid of confusion matrices for CWE-416 (no figure title)."""
    tools = [t for t in TOOL_ORDER if t in summary["by_tool"]]
    fig, axes = plt.subplots(2, 3, figsize=(9.0, 5.6))

    for ax, tool in zip(axes.flat, tools):
        counts = summary["by_tool"][tool]["confusion_matrix"]
        matrix = [[counts["TN"], counts["FP"]], [counts["FN"], counts["TP"]]]
        ax.imshow(matrix, cmap="Blues", vmin=0, vmax=max(458, max(map(max, matrix))))
        ax.set_xticks([0, 1], labels=["No alert", "Alert"])
        ax.set_yticks([0, 1], labels=["Good", "Bad"])
        ax.set_xlabel(display_tool(tool), fontweight="bold")
        threshold = max(458, max(map(max, matrix))) * 0.52
        for r_idx, row in enumerate(matrix):
            for c_idx, val in enumerate(row):
                ax.text(
                    c_idx,
                    r_idx,
                    str(val),
                    ha="center",
                    va="center",
                    fontsize=11,
                    fontweight="bold",
                    color="white" if val > threshold else "#111827",
                )

    fig.tight_layout()
    fig.savefig(output_file)
    plt.close(fig)


def main() -> None:
    configure_style()
    IMG_DIR.mkdir(parents=True, exist_ok=True)

    summaries = {name: json.loads(path.read_text()) for name, path in DATASETS.items()}

    plot_single_cwe_recommendation(
        summaries["CWE-416"], IMG_DIR / "recommendation_balanced.png"
    )
    plot_single_cwe_recommendation(
        summaries["CWE-121"], IMG_DIR / "cwe121_recommendation.png"
    )
    plot_single_cwe_recommendation(
        summaries["CWE-122"], IMG_DIR / "cwe122_recommendation.png"
    )
    plot_cross_cwe_profiles(summaries, IMG_DIR / "cross_cwe_recommendations.png")

    plot_wall_clock_boxplot(summaries["CWE-121"], IMG_DIR / "cwe121_wall_clock.png")
    plot_wall_clock_boxplot(summaries["CWE-122"], IMG_DIR / "cwe122_wall_clock.png")

    plot_repeatability(summaries["CWE-121"], IMG_DIR / "cwe121_repeatability.png")
    plot_repeatability(summaries["CWE-122"], IMG_DIR / "cwe122_repeatability.png")

    plot_confusion_matrices(summaries["CWE-416"], IMG_DIR / "confusion_matrix.png")
    print("Generated all titleless figures in", IMG_DIR)


if __name__ == "__main__":
    main()
