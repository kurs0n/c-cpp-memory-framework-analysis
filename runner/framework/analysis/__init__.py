"""Public API for benchmark result analysis."""

from .inputs import load_results
from .pipeline import generate_analysis
from .recommender import (
    RECOMMENDATION_PROFILES,
    CWERecommendation,
    RecommendationProfile,
    RecommendationReport,
    ToolRecommendationScore,
    build_recommendations_from_summary,
    format_recommendation_markdown,
    format_recommendation_text,
    load_summary_for_recommendation,
    recommend_tools,
    recommend_tools_from_summary,
)
from .statistics import analyze_results

__all__ = [
    "RECOMMENDATION_PROFILES",
    "CWERecommendation",
    "RecommendationProfile",
    "RecommendationReport",
    "ToolRecommendationScore",
    "analyze_results",
    "build_recommendations_from_summary",
    "format_recommendation_markdown",
    "format_recommendation_text",
    "generate_analysis",
    "load_results",
    "load_summary_for_recommendation",
    "recommend_tools",
    "recommend_tools_from_summary",
]
