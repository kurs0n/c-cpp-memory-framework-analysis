"""Recommend the best memory safety analysis tool per CWE from benchmark results."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from statistics import mean
from typing import Any

from .constants import BASELINE_TOOLS, STATIC_ANALYSIS_TOOLS
from .inputs import load_results


@dataclass(frozen=True)
class RecommendationProfile:
    """Weighted multi-criteria scoring configuration for tool selection."""

    name: str
    description: str
    f_beta: float
    detection_weight: float
    time_weight: float
    memory_weight: float
    reliability_weight: float
    min_detection_score: float = 0.05

    def __post_init__(self) -> None:
        if self.f_beta <= 0:
            raise ValueError("f_beta must be positive")
        weights = (
            self.detection_weight,
            self.time_weight,
            self.memory_weight,
            self.reliability_weight,
        )
        if any(weight < 0 for weight in weights):
            raise ValueError("All profile weights must be non-negative")
        total = sum(weights)
        if not math.isclose(total, 1.0, rel_tol=1e-6, abs_tol=1e-6):
            raise ValueError(f"Profile weights must sum to 1.0 (got {total:.6f})")
        if not 0.0 <= self.min_detection_score <= 1.0:
            raise ValueError("min_detection_score must be between 0.0 and 1.0")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


RECOMMENDATION_PROFILES: dict[str, RecommendationProfile] = {
    "balanced": RecommendationProfile(
        name="balanced",
        description=(
            "Balanced trade-off prioritizing detection effectiveness (F1 * sqrt(specificity)) "
            "while differentiating runtime slowdown, memory footprint, and stability."
        ),
        f_beta=1.0,
        detection_weight=0.75,
        time_weight=0.10,
        memory_weight=0.08,
        reliability_weight=0.07,
    ),
    "security": RecommendationProfile(
        name="security",
        description=(
            "Security-first audit profile prioritizing vulnerability recall (F2) "
            "over runtime or memory overhead."
        ),
        f_beta=2.0,
        detection_weight=0.90,
        time_weight=0.03,
        memory_weight=0.02,
        reliability_weight=0.05,
    ),
    "low-overhead": RecommendationProfile(
        name="low-overhead",
        description=(
            "CI/staging profile placing stronger weight on low runtime slowdown and "
            "memory footprint while still requiring viable detection."
        ),
        f_beta=1.0,
        detection_weight=0.45,
        time_weight=0.28,
        memory_weight=0.20,
        reliability_weight=0.07,
    ),
    "low-fp": RecommendationProfile(
        name="low-fp",
        description=(
            "Developer-ergonomics profile prioritizing precision and low false-positive "
            "rates (F0.5) to minimize alert fatigue."
        ),
        f_beta=0.5,
        detection_weight=0.75,
        time_weight=0.10,
        memory_weight=0.08,
        reliability_weight=0.07,
    ),
}


@dataclass
class ToolRecommendationScore:
    """Evaluated score breakdown for a single tool on a single CWE."""

    tool_name: str
    tool_type: str
    rank: int
    viable: bool
    composite_score: float | None
    detection_score: float | None
    time_efficiency_score: float | None
    memory_efficiency_score: float | None
    reliability_score: float
    sample_count: int
    confusion_matrix: dict[str, int]
    accuracy: float | None
    precision: float | None
    recall: float | None
    specificity: float | None
    f1_score: float | None
    f_beta_score: float | None
    mcc: float | None
    runtime_slowdown_factor: float | None
    runtime_memory_multiplier: float | None
    overhead_source: str
    median_wall_clock_s: float | None
    median_peak_rss_kb: float | None
    valid_run_rate: float
    stability_rate: float
    execution_errors: int
    unstable_testcases: int
    budget_exceeded: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CWERecommendation:
    """Recommendation result and ranked comparison for a single CWE."""

    cwe: str
    status: str
    recommended_tool: str | None
    recommended_tool_type: str | None
    best_dynamic: str | None
    best_static: str | None
    complementary_pair: dict[str, str] | None
    sample_count_max: int
    has_bad_cases: bool
    has_good_cases: bool
    rationale: str
    warnings: list[str] = field(default_factory=list)
    excluded_tools: list[str] = field(default_factory=list)
    ranking: list[ToolRecommendationScore] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["ranking"] = [entry.to_dict() for entry in self.ranking]
        return data


@dataclass
class OverallToolSummary:
    """Aggregated cross-CWE performance for a candidate tool."""

    tool_name: str
    tool_type: str
    rank: int
    cwes_evaluated: int
    cwes_viable: int
    cwes_won: int
    mean_composite_score: float | None
    mean_detection_score: float | None
    mean_f1_score: float | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RecommendationReport:
    """Complete CWE tool recommendation report."""

    profile: dict[str, Any]
    methodology: dict[str, str]
    excluded_tools: list[str]
    tool_type_filter: str | None
    budget_constraints: dict[str, float | None]
    by_cwe: dict[str, CWERecommendation]
    overall: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "methodology": self.methodology,
            "excluded_tools": self.excluded_tools,
            "tool_type_filter": self.tool_type_filter,
            "budget_constraints": self.budget_constraints,
            "by_cwe": {
                cwe: rec.to_dict() for cwe, rec in sorted(self.by_cwe.items())
            },
            "overall": self.overall,
        }


def resolve_profile(profile: str | RecommendationProfile) -> RecommendationProfile:
    """Resolve a profile name or custom RecommendationProfile instance."""
    if isinstance(profile, RecommendationProfile):
        return profile
    normalized = profile.strip().lower()
    if normalized not in RECOMMENDATION_PROFILES:
        valid = ", ".join(sorted(RECOMMENDATION_PROFILES))
        raise ValueError(
            f"Unknown recommendation profile '{profile}'. Available profiles: {valid}"
        )
    return RECOMMENDATION_PROFILES[normalized]


def _normalize_cwe_label(cwe: str) -> str:
    cleaned = cwe.strip().upper().replace("-", "")
    if cleaned.isdigit():
        return f"CWE{cleaned}"
    return cleaned


def _compute_f_beta(tp: int, fp: int, fn: int, beta: float) -> float | None:
    beta_sq = beta * beta
    denominator = (1.0 + beta_sq) * tp + beta_sq * fn + fp
    if denominator <= 0:
        return None
    return ((1.0 + beta_sq) * tp) / denominator


def _compute_mcc(tp: int, fp: int, tn: int, fn: int) -> float | None:
    denom_sq = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    if denom_sq <= 0:
        return None
    return (tp * tn - fp * fn) / math.sqrt(denom_sq)


def _multiplier_to_efficiency_score(multiplier: float | None) -> float | None:
    """Map an overhead multiplier (>= 1.0) into (0, 1] using inverse square-root decay."""
    if multiplier is None or not math.isfinite(multiplier):
        return None
    clamped = max(1.0, multiplier)
    return 1.0 / math.sqrt(clamped)


def _extract_paired_multiplier(
    summary: Mapping[str, Any],
    cwe: str,
    tool_name: str,
    metric_key: str,
    factor_key: str,
) -> tuple[float | None, str | None]:
    overhead_by_flavor = summary.get("overhead_vs_native", {}).get("by_flavor", {})
    if not isinstance(overhead_by_flavor, Mapping):
        return None, None

    # Prefer 'good' flavor (steady-state runtime without crash/symbolizer artifacts),
    # falling back to 'bad' flavor if 'good' was not measured.
    for flavor in ("good", "bad"):
        flavor_data = overhead_by_flavor.get(flavor)
        if not isinstance(flavor_data, Mapping):
            continue
        metric_section = flavor_data.get(metric_key, {})
        if not isinstance(metric_section, Mapping):
            continue
        cwe_section = metric_section.get("by_cwe", {}).get(cwe, {})
        if not isinstance(cwe_section, Mapping):
            continue
        tool_stats = cwe_section.get(tool_name)
        if not isinstance(tool_stats, Mapping):
            continue
        factor_stats = tool_stats.get(factor_key, {})
        if not isinstance(factor_stats, Mapping):
            continue
        median_val = factor_stats.get("median")
        if isinstance(median_val, (int, float)) and math.isfinite(median_val) and median_val > 0:
            return float(median_val), f"paired_vs_native_{flavor}"
    return None, None


def _compute_reliability(tool_summary: Mapping[str, Any]) -> tuple[float, float, float, int, int]:
    consistency = tool_summary.get("run_detection_consistency", {})
    valid_runs = int(consistency.get("execution_count", 0) or 0)
    error_runs = int(tool_summary.get("execution_errors_excluded", 0) or 0)
    unstable_cases = int(consistency.get("unstable_testcases", 0) or 0)

    total_runs = valid_runs + error_runs
    valid_run_rate = (valid_runs / total_runs) if total_runs > 0 else 0.0

    per_flavor = consistency.get("per_testcase_detection_rate_by_flavor", {})
    total_cases = 0
    if isinstance(per_flavor, Mapping):
        for flavor_stats in per_flavor.values():
            if isinstance(flavor_stats, Mapping):
                total_cases += int(flavor_stats.get("count", 0) or 0)
    if total_cases <= 0:
        total_cases = int(tool_summary.get("sample_count", 0) or 0)

    stability_rate = (
        max(0.0, 1.0 - (unstable_cases / total_cases)) if total_cases > 0 else 1.0
    )
    reliability_score = valid_run_rate * stability_rate
    return (
        reliability_score,
        valid_run_rate,
        stability_rate,
        error_runs,
        unstable_cases,
    )


def _compute_composite_score(
    detection_score: float | None,
    time_score: float | None,
    memory_score: float | None,
    reliability_score: float,
    profile: RecommendationProfile,
) -> float | None:
    """
    Compute composite score in [0, 1]:
        Score = S_det * (w_det + w_time * S_time + w_mem * S_mem + w_rel * S_rel)

    Scaling secondary criteria by S_det ensures that low overhead or high stability
    can never allow a non-detecting tool to outrank an effective detector.
    Missing optional efficiency metrics redistribute their weights proportionally.
    """
    if detection_score is None:
        return None
    if detection_score <= 0.0:
        return 0.0

    weighted_components: list[tuple[float, float]] = [
        (profile.detection_weight, 1.0),
        (profile.reliability_weight, reliability_score),
    ]
    if time_score is not None:
        weighted_components.append((profile.time_weight, time_score))
    if memory_score is not None:
        weighted_components.append((profile.memory_weight, memory_score))

    weight_sum = sum(weight for weight, _ in weighted_components)
    if weight_sum <= 0.0:
        return detection_score

    efficiency_factor = (
        sum(weight * score for weight, score in weighted_components) / weight_sum
    )
    return detection_score * efficiency_factor


def _format_pct(value: float | None) -> str:
    return f"{value:.1%}" if value is not None else "N/A"


def _format_mult(value: float | None) -> str:
    return f"{value:.2f}x" if value is not None else "N/A"


def _build_rationale(
    cwe: str,
    status: str,
    ranking: Sequence[ToolRecommendationScore],
    profile: RecommendationProfile,
) -> str:
    if status == "insufficient_data":
        return (
            f"Insufficient vulnerable ('bad') testcases for {cwe} to evaluate "
            "vulnerability detection effectiveness."
        )
    if status == "no_viable_tool" or not ranking:
        return (
            f"No evaluated tool reached the minimum detection threshold "
            f"(>= {profile.min_detection_score:.0%}) with positive discrimination for {cwe}."
        )

    winner = ranking[0]
    parts = [
        (
            f"{winner.tool_name} ({winner.tool_type}) ranks #1 for {cwe} under the "
            f"'{profile.name}' profile (score={winner.composite_score:.3f}, "
            f"F1={_format_pct(winner.f1_score)}, recall={_format_pct(winner.recall)}, "
            f"precision={_format_pct(winner.precision)}"
        )
    ]
    if winner.specificity is not None:
        parts[-1] += f", specificity={_format_pct(winner.specificity)}"
    parts[-1] += ")."

    if winner.tool_type == "static":
        scan_note = (
            f"median scan time {winner.median_wall_clock_s:.4f}s"
            if winner.median_wall_clock_s is not None
            else "static scan"
        )
        parts.append(f"Incurs 0% runtime overhead ({scan_note}).")
    elif winner.runtime_slowdown_factor is not None:
        parts.append(
            f"Runtime cost: {_format_mult(winner.runtime_slowdown_factor)} slowdown, "
            f"{_format_mult(winner.runtime_memory_multiplier)} Peak RSS."
        )

    if len(ranking) > 1:
        runner_up = ranking[1]
        if runner_up.viable and runner_up.composite_score is not None:
            gap = (winner.composite_score or 0.0) - runner_up.composite_score
            if (
                winner.f1_score is not None
                and runner_up.f1_score is not None
                and abs(winner.f1_score - runner_up.f1_score) <= 0.01
            ):
                parts.append(
                    f"Matches {runner_up.tool_name} on F1 ({_format_pct(runner_up.f1_score)}) "
                    f"with better efficiency/reliability "
                    f"({_format_mult(runner_up.runtime_slowdown_factor)} slowdown for {runner_up.tool_name})."
                )
            elif gap < 0.02:
                parts.append(
                    f"Close margin (+{gap:.3f}) ahead of {runner_up.tool_name} "
                    f"(score={runner_up.composite_score:.3f}, F1={_format_pct(runner_up.f1_score)})."
                )
            else:
                parts.append(
                    f"Outperforms runner-up {runner_up.tool_name} "
                    f"(score={runner_up.composite_score:.3f}, F1={_format_pct(runner_up.f1_score)})."
                )
    return " ".join(parts)


def _score_tool_for_cwe(
    cwe: str,
    tool_name: str,
    tool_summary: Mapping[str, Any],
    summary: Mapping[str, Any],
    profile: RecommendationProfile,
    min_dynamic_time_s: float | None,
    min_dynamic_rss_kb: float | None,
    *,
    max_slowdown: float | None = None,
    max_memory_multiplier: float | None = None,
) -> ToolRecommendationScore:
    tool_type = "static" if tool_name in STATIC_ANALYSIS_TOOLS else "dynamic"
    cm = tool_summary.get("confusion_matrix", {})
    tp = int(cm.get("TP", 0) or 0)
    fp = int(cm.get("FP", 0) or 0)
    tn = int(cm.get("TN", 0) or 0)
    fn = int(cm.get("FN", 0) or 0)
    sample_count = int(tool_summary.get("sample_count", tp + fp + tn + fn) or 0)

    metrics = tool_summary.get("metrics", {})
    accuracy = metrics.get("accuracy", {}).get("estimate")
    precision = metrics.get("precision", {}).get("estimate")
    recall = metrics.get("recall", {}).get("estimate")
    specificity = metrics.get("specificity", {}).get("estimate")
    f1_score = metrics.get("f1_score", {}).get("estimate")

    positives = tp + fn
    negatives = tn + fp
    f_beta_score = _compute_f_beta(tp, fp, fn, profile.f_beta) if positives > 0 else None
    mcc = _compute_mcc(tp, fp, tn, fn) if (positives > 0 and negatives > 0) else None

    if positives == 0:
        detection_score: float | None = None
    elif negatives > 0 and specificity is not None:
        detection_score = (f_beta_score or 0.0) * math.sqrt(max(0.0, float(specificity)))
    else:
        detection_score = float(recall) if recall is not None else 0.0

    performance = tool_summary.get("performance", {})
    median_wall_s = performance.get("wall_clock_time_s", {}).get("median")
    median_rss_kb = performance.get("peak_rss_kb", {}).get("median")
    median_wall_float = float(median_wall_s) if isinstance(median_wall_s, (int, float)) else None
    median_rss_float = float(median_rss_kb) if isinstance(median_rss_kb, (int, float)) else None

    if tool_type == "static":
        slowdown_factor: float | None = 1.0
        memory_multiplier: float | None = 1.0
        overhead_source = "static_zero_runtime_overhead"
    else:
        slowdown_factor, time_src = _extract_paired_multiplier(
            summary, cwe, tool_name, "wall_clock_time_s", "slowdown_factor"
        )
        memory_multiplier, mem_src = _extract_paired_multiplier(
            summary, cwe, tool_name, "peak_rss_kb", "memory_multiplier"
        )
        overhead_source = time_src or mem_src or "unavailable"

        if (
            slowdown_factor is None
            and median_wall_float is not None
            and min_dynamic_time_s is not None
            and min_dynamic_time_s > 0
        ):
            slowdown_factor = median_wall_float / min_dynamic_time_s
            overhead_source = "relative_dynamic_median"
        if (
            memory_multiplier is None
            and median_rss_float is not None
            and min_dynamic_rss_kb is not None
            and min_dynamic_rss_kb > 0
        ):
            memory_multiplier = median_rss_float / min_dynamic_rss_kb
            if overhead_source == "unavailable":
                overhead_source = "relative_dynamic_median"

    time_score = _multiplier_to_efficiency_score(slowdown_factor)
    memory_score = _multiplier_to_efficiency_score(memory_multiplier)
    (
        reliability_score,
        valid_run_rate,
        stability_rate,
        error_runs,
        unstable_cases,
    ) = _compute_reliability(tool_summary)

    composite_score = _compute_composite_score(
        detection_score=detection_score,
        time_score=time_score,
        memory_score=memory_score,
        reliability_score=reliability_score,
        profile=profile,
    )

    notes: list[str] = []
    budget_exceeded = False
    if (
        max_slowdown is not None
        and slowdown_factor is not None
        and slowdown_factor > max_slowdown
    ):
        budget_exceeded = True
        notes.append(
            f"Exceeds runtime slowdown budget ({slowdown_factor:.2f}x > {max_slowdown:.2f}x)."
        )
    if (
        max_memory_multiplier is not None
        and memory_multiplier is not None
        and memory_multiplier > max_memory_multiplier
    ):
        budget_exceeded = True
        notes.append(
            f"Exceeds Peak RSS multiplier budget ({memory_multiplier:.2f}x > {max_memory_multiplier:.2f}x)."
        )

    if positives == 0:
        viable = False
        notes.append("No vulnerable ('bad') testcases evaluated.")
    else:
        viable = (
            not budget_exceeded
            and detection_score is not None
            and detection_score >= profile.min_detection_score
            and tp > 0
            and (mcc is None or mcc > 0.0)
        )
        if tp == 0:
            notes.append("Zero true positives detected for this CWE.")
        elif detection_score is not None and detection_score < profile.min_detection_score:
            notes.append(
                f"Detection score ({detection_score:.3f}) below viability threshold "
                f"({profile.min_detection_score:.2f})."
            )
        if mcc is not None and mcc <= 0.0:
            notes.append(
                f"Non-informative classifier (MCC={mcc:.3f} <= 0); detection rate does not exceed false-positive rate."
            )
        if specificity is not None and specificity < 0.80:
            notes.append(f"High false-positive rate ({1.0 - specificity:.1%}).")
        if valid_run_rate < 0.90:
            notes.append(f"Elevated execution/compilation errors ({error_runs} failed runs).")
        if unstable_cases > 0:
            notes.append(f"Run-to-run detection instability on {unstable_cases} testcase(s).")

    return ToolRecommendationScore(
        tool_name=tool_name,
        tool_type=tool_type,
        rank=0,
        viable=viable,
        composite_score=composite_score,
        detection_score=detection_score,
        time_efficiency_score=time_score,
        memory_efficiency_score=memory_score,
        reliability_score=reliability_score,
        sample_count=sample_count,
        confusion_matrix={"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        accuracy=float(accuracy) if isinstance(accuracy, (int, float)) else None,
        precision=float(precision) if isinstance(precision, (int, float)) else None,
        recall=float(recall) if isinstance(recall, (int, float)) else None,
        specificity=float(specificity) if isinstance(specificity, (int, float)) else None,
        f1_score=float(f1_score) if isinstance(f1_score, (int, float)) else None,
        f_beta_score=f_beta_score,
        mcc=mcc,
        runtime_slowdown_factor=slowdown_factor,
        runtime_memory_multiplier=memory_multiplier,
        overhead_source=overhead_source,
        median_wall_clock_s=median_wall_float,
        median_peak_rss_kb=median_rss_float,
        valid_run_rate=valid_run_rate,
        stability_rate=stability_rate,
        execution_errors=error_runs,
        unstable_testcases=unstable_cases,
        budget_exceeded=budget_exceeded,
        notes=notes,
    )


def _rank_sort_key(score: ToolRecommendationScore) -> tuple[Any, ...]:
    return (
        0 if score.viable else 1,
        -(score.composite_score if score.composite_score is not None else -1.0),
        -(score.detection_score if score.detection_score is not None else -1.0),
        -(score.f1_score if score.f1_score is not None else -1.0),
        score.runtime_slowdown_factor if score.runtime_slowdown_factor is not None else float("inf"),
        score.median_wall_clock_s if score.median_wall_clock_s is not None else float("inf"),
        score.runtime_memory_multiplier if score.runtime_memory_multiplier is not None else float("inf"),
        score.tool_name,
    )


def build_recommendations_from_summary(
    summary: Mapping[str, Any],
    *,
    profile: str | RecommendationProfile = "balanced",
    exclude_tools: Sequence[str] = tuple(sorted(BASELINE_TOOLS)),
    tool_type: str | None = None,
    cwe_filter: str | None = None,
    max_slowdown: float | None = None,
    max_memory_multiplier: float | None = None,
) -> RecommendationReport:
    """
    Build structured per-CWE and overall tool recommendations from an analysis summary.
    """
    resolved_profile = resolve_profile(profile)
    normalized_type = tool_type.strip().lower() if tool_type else None
    if normalized_type not in (None, "static", "dynamic"):
        raise ValueError("tool_type must be 'static', 'dynamic', or None")
    if max_slowdown is not None and (not math.isfinite(max_slowdown) or max_slowdown < 1.0):
        raise ValueError("max_slowdown must be finite and at least 1.0")
    if max_memory_multiplier is not None and (
        not math.isfinite(max_memory_multiplier) or max_memory_multiplier < 1.0
    ):
        raise ValueError("max_memory_multiplier must be finite and at least 1.0")

    excluded_set = {name.strip() for name in exclude_tools if name.strip()}
    by_cwe_raw = summary.get("by_cwe", {})
    if not isinstance(by_cwe_raw, Mapping):
        raise TypeError("Summary is missing a valid 'by_cwe' mapping")

    target_cwe = _normalize_cwe_label(cwe_filter) if cwe_filter else None
    cwe_recommendations: dict[str, CWERecommendation] = {}

    for cwe, tools_map in sorted(by_cwe_raw.items()):
        if target_cwe and target_cwe not in _normalize_cwe_label(str(cwe)):
            continue
        if not isinstance(tools_map, Mapping):
            continue

        present_excluded = sorted(t for t in tools_map if t in excluded_set)
        candidate_items = [
            (tool_name, tool_data)
            for tool_name, tool_data in sorted(tools_map.items())
            if tool_name not in excluded_set
            and (
                normalized_type is None
                or (
                    ("static" if tool_name in STATIC_ANALYSIS_TOOLS else "dynamic")
                    == normalized_type
                )
            )
        ]

        # Pre-compute dynamic fallbacks in case 'native' baseline was not run.
        dynamic_times = [
            float(tool_data["performance"]["wall_clock_time_s"]["median"])
            for tool_name, tool_data in candidate_items
            if tool_name not in STATIC_ANALYSIS_TOOLS
            and isinstance(
                tool_data.get("performance", {}).get("wall_clock_time_s", {}).get("median"),
                (int, float),
            )
            and tool_data["performance"]["wall_clock_time_s"]["median"] > 0
        ]
        dynamic_rss = [
            float(tool_data["performance"]["peak_rss_kb"]["median"])
            for tool_name, tool_data in candidate_items
            if tool_name not in STATIC_ANALYSIS_TOOLS
            and isinstance(
                tool_data.get("performance", {}).get("peak_rss_kb", {}).get("median"),
                (int, float),
            )
            and tool_data["performance"]["peak_rss_kb"]["median"] > 0
        ]
        min_dynamic_time = min(dynamic_times) if dynamic_times else None
        min_dynamic_rss = min(dynamic_rss) if dynamic_rss else None

        scored = [
            _score_tool_for_cwe(
                cwe=str(cwe),
                tool_name=tool_name,
                tool_summary=tool_data,
                summary=summary,
                profile=resolved_profile,
                min_dynamic_time_s=min_dynamic_time,
                min_dynamic_rss_kb=min_dynamic_rss,
                max_slowdown=max_slowdown,
                max_memory_multiplier=max_memory_multiplier,
            )
            for tool_name, tool_data in candidate_items
        ]
        scored.sort(key=_rank_sort_key)
        for index, entry in enumerate(scored, start=1):
            entry.rank = index

        has_bad = any(
            (entry.confusion_matrix["TP"] + entry.confusion_matrix["FN"]) > 0
            for entry in scored
        )
        has_good = any(
            (entry.confusion_matrix["TN"] + entry.confusion_matrix["FP"]) > 0
            for entry in scored
        )
        sample_count_max = max((entry.sample_count for entry in scored), default=0)

        viable_tools = [entry for entry in scored if entry.viable]
        if not has_bad:
            status = "insufficient_data"
            winner = None
        elif not viable_tools:
            status = "no_viable_tool"
            winner = None
        else:
            status = "recommended"
            winner = viable_tools[0]

        best_dynamic = next(
            (entry.tool_name for entry in viable_tools if entry.tool_type == "dynamic"),
            None,
        )
        best_static = next(
            (entry.tool_name for entry in viable_tools if entry.tool_type == "static"),
            None,
        )
        complementary_pair: dict[str, str] | None = None
        if best_static and best_dynamic:
            complementary_pair = {
                "static": best_static,
                "dynamic": best_dynamic,
                "rationale": (
                    f"Use {best_static} for fast zero-runtime-overhead static screening "
                    f"(IDE/PR checks) combined with {best_dynamic} for high-precision "
                    f"dynamic verification in CI/test suites."
                ),
            }

        warnings: list[str] = []
        if not candidate_items:
            warnings.append("No candidate tools available after applying filters.")
        if sample_count_max < 10 and sample_count_max > 0:
            warnings.append(
                f"Small sample size (n={sample_count_max} testcases); treat recommendation as preliminary."
            )
        if has_bad and not has_good:
            warnings.append(
                "Only vulnerable ('bad') testcases were evaluated; false-positive rate "
                "and specificity could not be assessed."
            )
        if winner is not None:
            if winner.specificity is not None and winner.specificity < 0.80:
                warnings.append(
                    f"Recommended tool '{winner.tool_name}' has a high false-positive rate "
                    f"({1.0 - winner.specificity:.1%})."
                )
            if winner.overhead_source == "paired_vs_native_bad":
                warnings.append(
                    "Runtime overhead is estimated from 'bad' flavor runs (no 'good' baseline "
                    "available); crash-handling time may inflate dynamic tool slowdown."
                )
            elif winner.overhead_source == "relative_dynamic_median":
                warnings.append(
                    "No 'native' baseline was present; runtime overhead was estimated "
                    "relative to the fastest dynamic tool."
                )
            if len(viable_tools) > 1:
                runner_up = viable_tools[1]
                if (
                    winner.composite_score is not None
                    and runner_up.composite_score is not None
                    and abs(winner.composite_score - runner_up.composite_score) < 0.02
                ):
                    warnings.append(
                        f"Near-tie between '{winner.tool_name}' ({winner.composite_score:.3f}) "
                        f"and '{runner_up.tool_name}' ({runner_up.composite_score:.3f}); "
                        "consider project constraints."
                    )

        rationale = _build_rationale(str(cwe), status, scored, resolved_profile)
        cwe_recommendations[str(cwe)] = CWERecommendation(
            cwe=str(cwe),
            status=status,
            recommended_tool=winner.tool_name if winner else None,
            recommended_tool_type=winner.tool_type if winner else None,
            best_dynamic=best_dynamic,
            best_static=best_static,
            complementary_pair=complementary_pair,
            sample_count_max=sample_count_max,
            has_bad_cases=has_bad,
            has_good_cases=has_good,
            rationale=rationale,
            warnings=warnings,
            excluded_tools=present_excluded,
            ranking=scored,
        )

    overall = _build_overall_summary(cwe_recommendations)
    methodology = {
        "composite_formula": (
            "Score = S_det * (w_det + w_time * S_time + w_mem * S_mem + w_rel * S_rel)"
        ),
        "detection_score": (
            "F_beta * sqrt(specificity) when both good and bad flavors exist; "
            "recall when only bad flavor exists."
        ),
        "efficiency_score": (
            "1 / sqrt(max(1.0, multiplier)) using paired good-flavor median "
            "overhead vs native (static tools have 1.0x runtime multiplier / 0% runtime overhead)."
        ),
        "reliability_score": (
            "valid_run_rate * (1 - unstable_testcases / total_testcases)."
        ),
        "viability_rule": (
            f"A tool is viable for a CWE when TP > 0, S_det >= {resolved_profile.min_detection_score:.2f}, "
            "MCC > 0 (when both flavors are evaluated), and it satisfies any active overhead budgets."
        ),
    }
    return RecommendationReport(
        profile=resolved_profile.to_dict(),
        methodology=methodology,
        excluded_tools=sorted(excluded_set),
        tool_type_filter=normalized_type,
        budget_constraints={
            "max_slowdown": max_slowdown,
            "max_memory_multiplier": max_memory_multiplier,
        },
        by_cwe=cwe_recommendations,
        overall=overall,
    )


def _build_overall_summary(
    by_cwe: Mapping[str, CWERecommendation],
) -> dict[str, Any]:
    tool_entries: dict[str, list[ToolRecommendationScore]] = {}
    wins: dict[str, int] = {}
    for rec in by_cwe.values():
        if rec.recommended_tool:
            wins[rec.recommended_tool] = wins.get(rec.recommended_tool, 0) + 1
        for entry in rec.ranking:
            tool_entries.setdefault(entry.tool_name, []).append(entry)

    overall_ranking: list[OverallToolSummary] = []
    for tool_name, entries in tool_entries.items():
        comp_values = [
            entry.composite_score
            for entry in entries
            if entry.composite_score is not None
        ]
        det_values = [
            entry.detection_score
            for entry in entries
            if entry.detection_score is not None
        ]
        f1_values = [
            entry.f1_score for entry in entries if entry.f1_score is not None
        ]
        overall_ranking.append(
            OverallToolSummary(
                tool_name=tool_name,
                tool_type=entries[0].tool_type,
                rank=0,
                cwes_evaluated=len(entries),
                cwes_viable=sum(1 for entry in entries if entry.viable),
                cwes_won=wins.get(tool_name, 0),
                mean_composite_score=mean(comp_values) if comp_values else None,
                mean_detection_score=mean(det_values) if det_values else None,
                mean_f1_score=mean(f1_values) if f1_values else None,
            )
        )

    overall_ranking.sort(
        key=lambda item: (
            0 if item.cwes_viable > 0 else 1,
            -(item.mean_composite_score if item.mean_composite_score is not None else -1.0),
            -item.cwes_won,
            -(item.mean_detection_score if item.mean_detection_score is not None else -1.0),
            item.tool_name,
        )
    )
    for index, item in enumerate(overall_ranking, start=1):
        item.rank = index

    viable_overall = [item for item in overall_ranking if item.cwes_viable > 0]
    best_overall = viable_overall[0].tool_name if viable_overall else None
    best_dynamic = next(
        (item.tool_name for item in viable_overall if item.tool_type == "dynamic"),
        None,
    )
    best_static = next(
        (item.tool_name for item in viable_overall if item.tool_type == "static"),
        None,
    )
    return {
        "cwes_evaluated": len(by_cwe),
        "recommended_tool": best_overall,
        "best_dynamic": best_dynamic,
        "best_static": best_static,
        "ranking": [item.to_dict() for item in overall_ranking],
    }


def recommend_tools_from_summary(
    summary: Mapping[str, Any],
    *,
    profile: str | RecommendationProfile = "balanced",
    exclude_tools: Sequence[str] = tuple(sorted(BASELINE_TOOLS)),
    tool_type: str | None = None,
    cwe_filter: str | None = None,
    max_slowdown: float | None = None,
    max_memory_multiplier: float | None = None,
) -> dict[str, Any]:
    """Return a JSON-serializable recommendation dictionary from an analysis summary."""
    return build_recommendations_from_summary(
        summary,
        profile=profile,
        exclude_tools=exclude_tools,
        tool_type=tool_type,
        cwe_filter=cwe_filter,
        max_slowdown=max_slowdown,
        max_memory_multiplier=max_memory_multiplier,
    ).to_dict()


def recommend_tools(
    rows: Sequence[Mapping[str, Any]],
    *,
    confidence_level: float = 0.95,
    profile: str | RecommendationProfile = "balanced",
    exclude_tools: Sequence[str] = tuple(sorted(BASELINE_TOOLS)),
    tool_type: str | None = None,
    cwe_filter: str | None = None,
    max_slowdown: float | None = None,
    max_memory_multiplier: float | None = None,
) -> dict[str, Any]:
    """Analyze normalized benchmark rows and return CWE tool recommendations."""
    from .statistics import analyze_results

    summary = analyze_results(rows, confidence_level=confidence_level)
    return recommend_tools_from_summary(
        summary,
        profile=profile,
        exclude_tools=exclude_tools,
        tool_type=tool_type,
        cwe_filter=cwe_filter,
        max_slowdown=max_slowdown,
        max_memory_multiplier=max_memory_multiplier,
    )


def load_summary_for_recommendation(
    input_paths: Sequence[Path],
    *,
    confidence_level: float = 0.95,
) -> dict[str, Any]:
    """
    Load either a pre-computed summary.json or one/more raw CSV/JSON benchmark files
    (or directories containing them) and return an analysis summary dict.
    """
    from .statistics import analyze_results

    if not input_paths:
        raise ValueError("At least one input path is required")

    resolved_files: list[Path] = []
    for path in input_paths:
        if not path.exists():
            raise FileNotFoundError(f"Input path not found: {path}")
        if path.is_dir():
            candidates = sorted(
                item
                for item in path.iterdir()
                if item.is_file() and item.suffix.lower() in (".csv", ".json")
            )
            if not candidates:
                raise ValueError(f"No .csv or .json files found in directory: {path}")
            resolved_files.extend(candidates)
        else:
            resolved_files.append(path)

    # Fast path: single pre-computed analysis summary.json
    if len(resolved_files) == 1 and resolved_files[0].suffix.lower() == ".json":
        with resolved_files[0].open(encoding="utf-8") as file:
            data = json.load(file)
        if isinstance(data, dict) and "by_cwe" in data and "by_tool" in data:
            return data

    all_rows: list[dict[str, Any]] = []
    for file_path in resolved_files:
        all_rows.extend(load_results(file_path))

    if not all_rows:
        raise ValueError("No benchmark records loaded from the specified input(s)")
    return analyze_results(all_rows, confidence_level=confidence_level)


def format_recommendation_text(report: Mapping[str, Any]) -> str:
    """Format a recommendation report as a clean plain-text table for terminal output."""
    profile = report["profile"]
    lines: list[str] = [
        "",
        "CWE TOOL RECOMMENDATION REPORT",
        f"Profile: {profile['name']} ({profile['description']})",
        (
            f"Weights: detection={profile['detection_weight']:.0%} (F{profile['f_beta']:g}), "
            f"time={profile['time_weight']:.0%}, memory={profile['memory_weight']:.0%}, "
            f"reliability={profile['reliability_weight']:.0%}"
        ),
    ]
    excluded = report.get("excluded_tools") or []
    if excluded:
        lines.append(f"Excluded baseline/filtered tools: {', '.join(excluded)}")
    budgets = report.get("budget_constraints") or {}
    active_budgets: list[str] = []
    if budgets.get("max_slowdown") is not None:
        active_budgets.append(f"max slowdown <= {budgets['max_slowdown']:.2f}x")
    if budgets.get("max_memory_multiplier") is not None:
        active_budgets.append(
            f"max RSS multiplier <= {budgets['max_memory_multiplier']:.2f}x"
        )
    if active_budgets:
        lines.append(f"Overhead budgets: {', '.join(active_budgets)}")

    by_cwe = report.get("by_cwe", {})
    if not by_cwe:
        lines.append("\nNo matching CWEs found in the provided benchmark data.")
        return "\n".join(lines)

    for cwe, rec in by_cwe.items():
        winner_label = rec["recommended_tool"] or "NONE"
        lines.extend(
            [
                "",
                f"=== {cwe} | Recommended: {winner_label} ({rec['status']}) ===",
                f"Rationale: {rec['rationale']}",
            ]
        )
        if rec.get("complementary_pair"):
            pair = rec["complementary_pair"]
            lines.append(
                f"CI/CD Pair: static={pair['static']} + dynamic={pair['dynamic']}"
            )
        for warning in rec.get("warnings", []):
            lines.append(f"Warning: {warning}")

        header = (
            f"{'Rank':>4} | {'Tool':<12} | {'Type':<7} | {'Score':>6} | "
            f"{'F1':>6} | {'Recall':>6} | {'Prec':>6} | {'Spec':>6} | "
            f"{'Slowdown':>9} | {'RSS Mult':>9} | {'Rel':>6} | {'Status':<11}"
        )
        lines.append(header)
        lines.append("-" * len(header))
        for entry in rec.get("ranking", []):
            score_txt = (
                f"{entry['composite_score']:.3f}"
                if entry["composite_score"] is not None
                else "N/A"
            )
            if entry["viable"]:
                status_txt = "VIABLE"
            elif entry.get("budget_exceeded"):
                status_txt = "OVER BUDGET"
            else:
                status_txt = "NOT VIABLE"
            lines.append(
                f"{entry['rank']:>4} | {entry['tool_name']:<12} | "
                f"{entry['tool_type']:<7} | {score_txt:>6} | "
                f"{_format_pct(entry['f1_score']):>6} | "
                f"{_format_pct(entry['recall']):>6} | "
                f"{_format_pct(entry['precision']):>6} | "
                f"{_format_pct(entry['specificity']):>6} | "
                f"{_format_mult(entry['runtime_slowdown_factor']):>9} | "
                f"{_format_mult(entry['runtime_memory_multiplier']):>9} | "
                f"{entry['reliability_score']:>6.1%} | {status_txt:<11}"
            )

    overall = report.get("overall", {})
    if overall.get("cwes_evaluated", 0) > 1:
        lines.extend(
            [
                "",
                "=== OVERALL CROSS-CWE SUMMARY ===",
                (
                    f"Best overall: {overall.get('recommended_tool') or 'NONE'} "
                    f"(dynamic: {overall.get('best_dynamic') or 'NONE'}, "
                    f"static: {overall.get('best_static') or 'NONE'})"
                ),
                (
                    f"{'Rank':>4} | {'Tool':<12} | {'Type':<7} | {'Mean Score':>10} | "
                    f"{'Mean F1':>8} | {'CWEs Won':>8} | {'Viable':>8}"
                ),
            ]
        )
        for item in overall.get("ranking", []):
            mean_score = (
                f"{item['mean_composite_score']:.3f}"
                if item["mean_composite_score"] is not None
                else "N/A"
            )
            lines.append(
                f"{item['rank']:>4} | {item['tool_name']:<12} | {item['tool_type']:<7} | "
                f"{mean_score:>10} | {_format_pct(item['mean_f1_score']):>8} | "
                f"{item['cwes_won']:>8} | {item['cwes_viable']}/{item['cwes_evaluated']:<6}"
            )

    return "\n".join(lines)


def format_recommendation_markdown(report: Mapping[str, Any]) -> str:
    """Format a recommendation report as Markdown suitable for thesis tables and docs."""
    profile = report["profile"]
    lines: list[str] = [
        "# CWE Tool Recommendation Report",
        "",
        f"- **Profile:** `{profile['name']}` — {profile['description']}",
        (
            f"- **Weights:** Detection `{profile['detection_weight']:.0%}` "
            f"(F{profile['f_beta']:g}), Time `{profile['time_weight']:.0%}`, "
            f"Memory `{profile['memory_weight']:.0%}`, "
            f"Reliability `{profile['reliability_weight']:.0%}`"
        ),
        f"- **Formula:** `{report['methodology']['composite_formula']}`",
    ]
    excluded = report.get("excluded_tools") or []
    if excluded:
        lines.append(f"- **Excluded tools:** {', '.join(f'`{t}`' for t in excluded)}")
    budgets = report.get("budget_constraints") or {}
    active_md_budgets: list[str] = []
    if budgets.get("max_slowdown") is not None:
        active_md_budgets.append(f"max slowdown `<= {budgets['max_slowdown']:.2f}x`")
    if budgets.get("max_memory_multiplier") is not None:
        active_md_budgets.append(
            f"max Peak RSS multiplier `<= {budgets['max_memory_multiplier']:.2f}x`"
        )
    if active_md_budgets:
        lines.append(f"- **Overhead budgets:** {', '.join(active_md_budgets)}")

    by_cwe = report.get("by_cwe", {})
    if not by_cwe:
        lines.extend(["", "_No matching CWEs found in the provided benchmark data._"])
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "",
            "## Summary by CWE",
            "",
            "| CWE | Recommended Tool | Best Dynamic | Best Static | Status |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for cwe, rec in by_cwe.items():
        lines.append(
            f"| {cwe} | **{rec['recommended_tool'] or 'None'}** | "
            f"{rec['best_dynamic'] or 'None'} | {rec['best_static'] or 'None'} | "
            f"`{rec['status']}` |"
        )

    for cwe, rec in by_cwe.items():
        lines.extend(
            [
                "",
                f"## {cwe}",
                "",
                f"**Recommended:** `{rec['recommended_tool'] or 'None'}`  ",
                f"**Rationale:** {rec['rationale']}",
            ]
        )
        if rec.get("complementary_pair"):
            pair = rec["complementary_pair"]
            lines.append(
                f"\n**Recommended CI/CD Pair:** `{pair['static']}` (static) + "
                f"`{pair['dynamic']}` (dynamic) — {pair['rationale']}"
            )
        for warning in rec.get("warnings", []):
            lines.append(f"\n> **Warning:** {warning}")

        lines.extend(
            [
                "",
                "| Rank | Tool | Type | Score | F1 | Recall | Precision | Specificity | Slowdown | RSS Mult | Reliability | Viable |",
                "| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
            ]
        )
        for entry in rec.get("ranking", []):
            score_txt = (
                f"{entry['composite_score']:.3f}"
                if entry["composite_score"] is not None
                else "N/A"
            )
            if entry["viable"]:
                viable_md = "Yes"
            elif entry.get("budget_exceeded"):
                viable_md = "No (over budget)"
            else:
                viable_md = "No"
            lines.append(
                f"| {entry['rank']} | `{entry['tool_name']}` | {entry['tool_type']} | "
                f"{score_txt} | {_format_pct(entry['f1_score'])} | "
                f"{_format_pct(entry['recall'])} | {_format_pct(entry['precision'])} | "
                f"{_format_pct(entry['specificity'])} | "
                f"{_format_mult(entry['runtime_slowdown_factor'])} | "
                f"{_format_mult(entry['runtime_memory_multiplier'])} | "
                f"{entry['reliability_score']:.1%} | "
                f"{viable_md} |"
            )

    overall = report.get("overall", {})
    if overall.get("cwes_evaluated", 0) > 1:
        lines.extend(
            [
                "",
                "## Overall Cross-CWE Ranking",
                "",
                "| Rank | Tool | Type | Mean Score | Mean F1 | CWEs Won | Viable CWEs |",
                "| ---: | :--- | :--- | ---: | ---: | ---: | ---: |",
            ]
        )
        for item in overall.get("ranking", []):
            mean_score = (
                f"{item['mean_composite_score']:.3f}"
                if item["mean_composite_score"] is not None
                else "N/A"
            )
            lines.append(
                f"| {item['rank']} | `{item['tool_name']}` | {item['tool_type']} | "
                f"{mean_score} | {_format_pct(item['mean_f1_score'])} | "
                f"{item['cwes_won']} | {item['cwes_viable']}/{item['cwes_evaluated']} |"
            )

    return "\n".join(lines) + "\n"
