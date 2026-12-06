import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from runner.framework.analysis import (
    RecommendationProfile,
    analyze_results,
    build_recommendations_from_summary,
    format_recommendation_markdown,
    format_recommendation_text,
    generate_analysis,
    load_summary_for_recommendation,
    recommend_tools,
    recommend_tools_from_summary,
)
from runner.framework.analysis.plots import _plot_cwe_recommendations
from runner.main import run_recommend


def _make_row(
    *,
    tool_name: str,
    testcase_id: str,
    cwe: str,
    flavor: str,
    detected: bool,
    wall_time: float,
    peak_rss: float,
    repetition: int = 1,
    outcome: str | None = None,
) -> dict[str, Any]:
    if outcome is None:
        if flavor == "bad":
            outcome = "TP" if detected else "FN"
        else:
            outcome = "FP" if detected else "TN"
    return {
        "tool_name": tool_name,
        "testcase_id": testcase_id,
        "cwe": cwe,
        "flavor": flavor,
        "stdin_data": "",
        "detected": detected,
        "outcome": outcome,
        "repetition": repetition,
        "metrics": {
            "wall_clock_time_s": wall_time,
            "user_time_s": wall_time * 0.8,
            "sys_time_s": wall_time * 0.1,
            "peak_rss_kb": peak_rss,
        },
    }


def _build_cwe_dataset(
    cwe: str,
    tool_specs: dict[str, dict[str, Any]],
    *,
    n_bad: int = 10,
    n_good: int = 10,
) -> list[dict[str, Any]]:
    """
    Build deterministic synthetic benchmark rows for one CWE.
    Each spec has: tp, fp, time_good, time_bad, rss_good, rss_bad.
    """
    rows: list[dict[str, Any]] = []
    for tool_name, spec in tool_specs.items():
        tp = spec["tp"]
        fp = spec["fp"]
        for i in range(n_bad):
            rows.append(
                _make_row(
                    tool_name=tool_name,
                    testcase_id=f"{cwe}_case_{i:02d}.c",
                    cwe=cwe,
                    flavor="bad",
                    detected=(i < tp),
                    wall_time=spec.get("time_bad", spec["time_good"]),
                    peak_rss=spec.get("rss_bad", spec["rss_good"]),
                )
            )
        for i in range(n_good):
            rows.append(
                _make_row(
                    tool_name=tool_name,
                    testcase_id=f"{cwe}_case_{i:02d}.c",
                    cwe=cwe,
                    flavor="good",
                    detected=(i < fp),
                    wall_time=spec["time_good"],
                    peak_rss=spec["rss_good"],
                )
            )
    return rows


class TestToolRecommender(unittest.TestCase):
    def test_profile_validation_rejects_invalid_weights_and_beta(self) -> None:
        with self.assertRaises(ValueError):
            RecommendationProfile(
                name="bad-sum",
                description="invalid",
                f_beta=1.0,
                detection_weight=0.5,
                time_weight=0.2,
                memory_weight=0.1,
                reliability_weight=0.1,
            )
        with self.assertRaises(ValueError):
            RecommendationProfile(
                name="bad-beta",
                description="invalid",
                f_beta=0.0,
                detection_weight=0.7,
                time_weight=0.1,
                memory_weight=0.1,
                reliability_weight=0.1,
            )
        with self.assertRaises(ValueError):
            recommend_tools_from_summary({"by_cwe": {}}, profile="nonexistent")

    def test_excludes_native_baseline_and_prefers_lower_overhead_on_detection_tie(
        self,
    ) -> None:
        rows = _build_cwe_dataset(
            "CWE415",
            {
                # Native catches double-free via glibc abort with 1x overhead,
                # but must be excluded by default as the uninstrumented baseline.
                "native": {"tp": 10, "fp": 0, "time_good": 0.001, "rss_good": 1000},
                "asan": {"tp": 10, "fp": 0, "time_good": 0.003, "rss_good": 1300},
                "valgrind": {"tp": 10, "fp": 0, "time_good": 0.400, "rss_good": 200000},
                "clang-tidy": {"tp": 7, "fp": 2, "time_good": 0.030, "rss_good": 90000},
                "cppcheck": {"tp": 4, "fp": 1, "time_good": 0.010, "rss_good": 9000},
                "ubsan": {"tp": 0, "fp": 0, "time_good": 0.0012, "rss_good": 1050},
            },
        )
        report = recommend_tools(rows, profile="balanced")
        cwe_rec = report["by_cwe"]["CWE415"]

        self.assertEqual(cwe_rec["status"], "recommended")
        self.assertEqual(cwe_rec["recommended_tool"], "asan")
        self.assertEqual(cwe_rec["best_dynamic"], "asan")
        self.assertEqual(cwe_rec["best_static"], "clang-tidy")
        self.assertEqual(cwe_rec["excluded_tools"], ["native"])
        self.assertEqual(
            cwe_rec["complementary_pair"]["static"], "clang-tidy"
        )
        self.assertEqual(
            cwe_rec["complementary_pair"]["dynamic"], "asan"
        )

        ranked_names = [entry["tool_name"] for entry in cwe_rec["ranking"]]
        self.assertNotIn("native", ranked_names)
        self.assertEqual(ranked_names[0], "asan")
        self.assertEqual(ranked_names[1], "valgrind")
        self.assertEqual(ranked_names[-1], "ubsan")

        ubsan_entry = next(e for e in cwe_rec["ranking"] if e["tool_name"] == "ubsan")
        self.assertFalse(ubsan_entry["viable"])
        self.assertEqual(ubsan_entry["composite_score"], 0.0)

        # Static tools report 1.0x runtime overhead (0% runtime penalty)
        clang_entry = next(
            e for e in cwe_rec["ranking"] if e["tool_name"] == "clang-tidy"
        )
        self.assertEqual(clang_entry["runtime_slowdown_factor"], 1.0)
        self.assertEqual(clang_entry["overhead_source"], "static_zero_runtime_overhead")

        # Dynamic tools use good-flavor paired overhead vs native
        asan_entry = cwe_rec["ranking"][0]
        self.assertEqual(asan_entry["overhead_source"], "paired_vs_native_good")
        self.assertAlmostEqual(asan_entry["runtime_slowdown_factor"], 3.0)

        # Check low-overhead profile demotes high-overhead Valgrind below static clang-tidy
        low_ov_report = recommend_tools(rows, profile="low-overhead")
        low_ov_names = [
            e["tool_name"] for e in low_ov_report["by_cwe"]["CWE415"]["ranking"]
        ]
        self.assertEqual(low_ov_names[0], "asan")
        self.assertEqual(low_ov_names[1], "clang-tidy")
        self.assertGreater(
            low_ov_names.index("valgrind"), low_ov_names.index("clang-tidy")
        )

    def test_budget_constraints_reject_over_budget_tools(self) -> None:
        rows = _build_cwe_dataset(
            "CWE415",
            {
                "native": {"tp": 10, "fp": 0, "time_good": 0.001, "rss_good": 1000},
                "asan": {"tp": 10, "fp": 0, "time_good": 0.003, "rss_good": 1300},
                "valgrind": {"tp": 10, "fp": 0, "time_good": 0.400, "rss_good": 200000},
                "clang-tidy": {"tp": 7, "fp": 2, "time_good": 0.030, "rss_good": 90000},
            },
        )
        summary = analyze_results(rows)

        report = recommend_tools_from_summary(
            summary,
            profile="balanced",
            max_slowdown=10.0,
            max_memory_multiplier=10.0,
        )
        ranking = report["by_cwe"]["CWE415"]["ranking"]
        valgrind_entry = next(e for e in ranking if e["tool_name"] == "valgrind")
        self.assertFalse(valgrind_entry["viable"])
        self.assertTrue(valgrind_entry["budget_exceeded"])
        self.assertEqual(report["by_cwe"]["CWE415"]["recommended_tool"], "asan")
        self.assertIn("OVER BUDGET", format_recommendation_text(report))
        self.assertIn("No (over budget)", format_recommendation_markdown(report))

        # Tight budget (< 3x) leaves only static tool viable
        tight_report = recommend_tools_from_summary(
            summary,
            profile="balanced",
            max_slowdown=2.0,
        )
        self.assertEqual(
            tight_report["by_cwe"]["CWE415"]["recommended_tool"], "clang-tidy"
        )

        with self.assertRaises(ValueError):
            recommend_tools_from_summary(summary, max_slowdown=0.5)
        with self.assertRaises(ValueError):
            recommend_tools_from_summary(summary, max_memory_multiplier=0.0)

    def test_always_alert_pathological_tool_is_rejected_even_in_security_profile(
        self,
    ) -> None:
        rows = _build_cwe_dataset(
            "CWE121",
            {
                "native": {"tp": 0, "fp": 0, "time_good": 0.001, "rss_good": 1000},
                # Flags every single case (good and bad): TP=10, FP=10, TN=0, FN=0
                "noisy-tool": {"tp": 10, "fp": 10, "time_good": 0.001, "rss_good": 1000},
                "asan": {"tp": 9, "fp": 0, "time_good": 0.003, "rss_good": 2000},
            },
        )
        report = recommend_tools(rows, profile="security")
        cwe_rec = report["by_cwe"]["CWE121"]

        self.assertEqual(cwe_rec["recommended_tool"], "asan")
        noisy = next(e for e in cwe_rec["ranking"] if e["tool_name"] == "noisy-tool")
        self.assertFalse(noisy["viable"])
        self.assertEqual(noisy["detection_score"], 0.0)
        self.assertEqual(noisy["composite_score"], 0.0)

    def test_multi_cwe_recommends_different_best_tools_and_overall_summary(
        self,
    ) -> None:
        rows = _build_cwe_dataset(
            "CWE121",
            {
                "native": {"tp": 0, "fp": 0, "time_good": 0.001, "rss_good": 1000},
                "asan": {"tp": 10, "fp": 0, "time_good": 0.0025, "rss_good": 1500},
                "ubsan": {"tp": 2, "fp": 0, "time_good": 0.0012, "rss_good": 1050},
                "cppcheck": {"tp": 6, "fp": 0, "time_good": 0.010, "rss_good": 8000},
            },
        ) + _build_cwe_dataset(
            "CWE476",
            {
                "native": {"tp": 10, "fp": 0, "time_good": 0.001, "rss_good": 1000},
                "asan": {"tp": 9, "fp": 0, "time_good": 0.003, "rss_good": 2000},
                "ubsan": {"tp": 10, "fp": 0, "time_good": 0.0011, "rss_good": 1050},
                "cppcheck": {"tp": 8, "fp": 0, "time_good": 0.010, "rss_good": 8000},
            },
        )
        summary = analyze_results(rows)
        report = summary["recommendations"]

        self.assertEqual(report["by_cwe"]["CWE121"]["recommended_tool"], "asan")
        self.assertEqual(report["by_cwe"]["CWE476"]["recommended_tool"], "ubsan")
        self.assertEqual(report["overall"]["cwes_evaluated"], 2)
        self.assertEqual(report["overall"]["recommended_tool"], "asan")
        self.assertEqual(report["overall"]["best_static"], "cppcheck")

        # Multi-CWE heatmap chart generation works cleanly
        with tempfile.TemporaryDirectory() as tmp_dir:
            chart_path = Path(tmp_dir) / "cwe_recommendations.png"
            _plot_cwe_recommendations(summary, chart_path)
            self.assertTrue(chart_path.is_file())
            self.assertGreater(chart_path.stat().st_size, 0)

    def test_no_viable_tool_and_insufficient_data_states(self) -> None:
        # All tools detect 0 vulnerabilities
        zero_rows = _build_cwe_dataset(
            "CWE362",
            {
                "native": {"tp": 0, "fp": 0, "time_good": 0.001, "rss_good": 1000},
                "asan": {"tp": 0, "fp": 0, "time_good": 0.002, "rss_good": 1500},
                "ubsan": {"tp": 0, "fp": 0, "time_good": 0.001, "rss_good": 1100},
            },
        )
        zero_report = recommend_tools(zero_rows)
        self.assertEqual(zero_report["by_cwe"]["CWE362"]["status"], "no_viable_tool")
        self.assertIsNone(zero_report["by_cwe"]["CWE362"]["recommended_tool"])

        # Only 'good' flavor tested -> cannot assess vulnerability detection
        good_only = _build_cwe_dataset(
            "CWE122",
            {
                "asan": {"tp": 0, "fp": 0, "time_good": 0.002, "rss_good": 1500},
            },
            n_bad=0,
            n_good=5,
        )
        good_report = recommend_tools(good_only)
        self.assertEqual(
            good_report["by_cwe"]["CWE122"]["status"], "insufficient_data"
        )
        self.assertIsNone(good_report["by_cwe"]["CWE122"]["recommended_tool"])

    def test_bad_only_without_native_uses_relative_overhead_and_emits_warnings(
        self,
    ) -> None:
        rows = _build_cwe_dataset(
            "CWE416",
            {
                "asan": {"tp": 4, "fp": 0, "time_good": 0.004, "rss_good": 2000},
                "valgrind": {"tp": 4, "fp": 0, "time_good": 0.400, "rss_good": 80000},
            },
            n_bad=4,
            n_good=0,
        )
        report = recommend_tools(rows)
        rec = report["by_cwe"]["CWE416"]

        self.assertEqual(rec["recommended_tool"], "asan")
        self.assertEqual(
            rec["ranking"][0]["overhead_source"], "relative_dynamic_median"
        )
        joined_warnings = " ".join(rec["warnings"]).lower()
        self.assertIn("small sample size", joined_warnings)
        self.assertIn("only vulnerable", joined_warnings)
        self.assertIn("no 'native' baseline", joined_warnings)

    def test_filters_by_cwe_and_tool_type_and_formats_outputs(self) -> None:
        rows = _build_cwe_dataset(
            "CWE415",
            {
                "native": {"tp": 10, "fp": 0, "time_good": 0.001, "rss_good": 1000},
                "asan": {"tp": 10, "fp": 0, "time_good": 0.003, "rss_good": 1300},
                "clang-tidy": {"tp": 8, "fp": 2, "time_good": 0.030, "rss_good": 90000},
                "cppcheck": {"tp": 5, "fp": 0, "time_good": 0.010, "rss_good": 9000},
            },
        )
        summary = analyze_results(rows)

        # Normalize CWE-415 / 415 filter
        static_report = build_recommendations_from_summary(
            summary,
            profile="low-fp",
            tool_type="static",
            cwe_filter="CWE-415",
        ).to_dict()
        self.assertEqual(list(static_report["by_cwe"].keys()), ["CWE415"])
        ranked = static_report["by_cwe"]["CWE415"]["ranking"]
        self.assertTrue(all(e["tool_type"] == "static" for e in ranked))

        text_output = format_recommendation_text(static_report)
        md_output = format_recommendation_markdown(static_report)
        self.assertIn("CWE TOOL RECOMMENDATION REPORT", text_output)
        self.assertIn("CWE415", text_output)
        self.assertIn("# CWE Tool Recommendation Report", md_output)
        self.assertIn("| CWE | Recommended Tool |", md_output)

    def test_load_summary_for_recommendation_and_cli_exports(self) -> None:
        rows = _build_cwe_dataset(
            "CWE121",
            {
                "native": {"tp": 0, "fp": 0, "time_good": 0.001, "rss_good": 1000},
                "asan": {"tp": 10, "fp": 0, "time_good": 0.003, "rss_good": 1500},
                "valgrind": {"tp": 9, "fp": 0, "time_good": 0.300, "rss_good": 120000},
            },
        )
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            raw_json = root / "benchmark.json"
            json_rows = [
                {
                    "tool_name": row["tool_name"],
                    "test_case": {
                        "path": row["testcase_id"],
                        "cwe": row["cwe"],
                        "flavor": row["flavor"],
                        "stdin_data": row["stdin_data"],
                    },
                    "detected": row["detected"],
                    "outcome": row["outcome"],
                    "repetition": row["repetition"],
                    "metrics": row["metrics"],
                }
                for row in rows
            ]
            raw_json.write_text(json.dumps(json_rows), encoding="utf-8")

            analysis_dir = root / "analysis"
            summary = generate_analysis(raw_json, analysis_dir)
            self.assertIn("recommendations", summary)
            self.assertTrue(
                (analysis_dir / "recommendations/cwe_recommendations.png").is_file()
            )

            # Loading pre-computed summary.json directly works
            summary_path = analysis_dir / "summary.json"
            loaded_summary = load_summary_for_recommendation([summary_path])
            self.assertEqual(
                loaded_summary["recommendations"]["by_cwe"]["CWE121"][
                    "recommended_tool"
                ],
                "asan",
            )

            # End-to-end CLI 'recommend' command writes JSON, Markdown, and chart
            out_json = root / "out" / "rec.json"
            out_md = root / "out" / "rec.md"
            out_chart = root / "out" / "rec.png"
            args = SimpleNamespace(
                input=[str(summary_path)],
                cwe=None,
                profile="balanced",
                tool_type="all",
                include_native=False,
                exclude_tools=None,
                max_slowdown=None,
                max_rss_mult=None,
                json=str(out_json),
                markdown=str(out_md),
                chart=str(out_chart),
            )
            exit_code = run_recommend(args)
            self.assertEqual(exit_code, 0)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_md.is_file())
            self.assertTrue(out_chart.is_file())
            exported = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(exported["by_cwe"]["CWE121"]["recommended_tool"], "asan")


if __name__ == "__main__":
    unittest.main()
