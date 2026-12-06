"""Backward-compatible imports for the benchmark analysis package."""

from runner.framework.analysis import (
    RECOMMENDATION_PROFILES,
    RecommendationProfile,
    analyze_results,
    build_recommendations_from_summary,
    generate_analysis,
    load_results,
    recommend_tools,
    recommend_tools_from_summary,
)
from runner.framework.analysis.constants import (
    BOOTSTRAP_ITERATIONS,
    BOOTSTRAP_SEED,
    OUTCOMES,
    PERFORMANCE_METRICS,
)

__all__ = [
    "BOOTSTRAP_ITERATIONS",
    "BOOTSTRAP_SEED",
    "OUTCOMES",
    "PERFORMANCE_METRICS",
    "RECOMMENDATION_PROFILES",
    "RecommendationProfile",
    "analyze_results",
    "build_recommendations_from_summary",
    "generate_analysis",
    "load_results",
    "recommend_tools",
    "recommend_tools_from_summary",
]
