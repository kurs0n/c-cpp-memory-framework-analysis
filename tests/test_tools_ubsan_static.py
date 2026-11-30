import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from runner.framework.analysis import analyze_results, generate_analysis
from runner.framework.compiler import CompilationError, Compiler
from runner.framework.executor import Executor
from runner.framework.models import (
    DetectionOutcome,
    ExecutionMetrics,
    TestCase,
    TestFlavor,
)
from runner.framework.reporter import Reporter
from runner.main import AVAILABLE_TOOLS
from runner.tools import (
    ClangTidyTool,
    CppcheckTool,
    UBSanTool,
)


class TestUBSanAndStaticTools(unittest.TestCase):
    def test_available_tools_registers_ubsan_clang_tidy_and_cppcheck(self) -> None:
        self.assertIs(AVAILABLE_TOOLS["ubsan"], UBSanTool)
        self.assertIs(AVAILABLE_TOOLS["clang-tidy"], ClangTidyTool)
        self.assertIs(AVAILABLE_TOOLS["cppcheck"], CppcheckTool)

    def test_static_analysis_params_synthetic_and_juliet_multifile(self) -> None:
        tool = CppcheckTool(Compiler(), Executor())

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            syn_file = root / "cwe415_double_free.c"
            syn_file.write_text("int main(void) { return 0; }\n", encoding="utf-8")

            bad_syn = TestCase(path=syn_file, cwe="CWE415", flavor=TestFlavor.BAD)
            defines, undefines, includes, sources = tool.get_static_analysis_params(bad_syn)
            self.assertEqual(defines, ["RUN_BAD"])
            self.assertEqual(undefines, ["RUN_GOOD"])
            self.assertEqual(includes, [])
            self.assertEqual(sources, [syn_file])

            good_syn = TestCase(path=syn_file, cwe="CWE415", flavor=TestFlavor.GOOD)
            defines, undefines, _, _ = tool.get_static_analysis_params(good_syn)
            self.assertEqual(defines, ["RUN_GOOD"])
            self.assertEqual(undefines, ["RUN_BAD"])

            juliet_dir = root / "juliet" / "testcases" / "CWE416"
            juliet_dir.mkdir(parents=True)
            primary = juliet_dir / "CWE416_Use_After_Free__malloc_free_char_22a.c"
            companion = juliet_dir / "CWE416_Use_After_Free__malloc_free_char_22b.c"
            primary.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            companion.write_text("void sink(void) {}\n", encoding="utf-8")

            juliet_good = TestCase(path=primary, cwe="CWE416", flavor=TestFlavor.GOOD)
            defines, undefines, _, sources = tool.get_static_analysis_params(juliet_good)
            self.assertEqual(defines, ["INCLUDEMAIN", "OMITBAD"])
            self.assertEqual(undefines, ["OMITGOOD"])
            self.assertEqual(sources, [primary, companion])
            self.assertFalse(any("testcasesupport" in s.parts for s in sources))

    def test_ubsan_compile_injects_expected_flags(self) -> None:
        mock_compiler = MagicMock(spec=Compiler)
        mock_compiler.compile.return_value = Path("/tmp/case_bad_ubsan")
        tool = UBSanTool(mock_compiler, Executor())
        tc = TestCase(path=Path("cwe121.c"), cwe="CWE121", flavor=TestFlavor.BAD)

        out = tool.compile(tc, Path("/tmp"))

        self.assertEqual(out, Path("/tmp/case_bad_ubsan"))
        _, kwargs = mock_compiler.compile.call_args
        self.assertIn("-fsanitize=undefined", kwargs["extra_flags"])
        self.assertIn("-fno-sanitize-recover=all", kwargs["extra_flags"])
        self.assertEqual(kwargs["defines"], ["RUN_BAD"])

    def test_ubsan_parse_diagnostics_classifies_common_ub(self) -> None:
        tool = UBSanTool(Compiler(), Executor())

        oob_stderr = (
            "cwe121.c:12:5: runtime error: index 10 out of bounds for type 'int[10]'\n"
            "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior cwe121.c:12:5 in\n"
        )
        detected, err_type, diag = tool.parse_diagnostics(oob_stderr)
        self.assertTrue(detected)
        self.assertEqual(err_type, "index-out-of-bounds")
        self.assertEqual(diag["file"], "cwe121.c")
        self.assertEqual(diag["line"], 12)
        self.assertEqual(diag["column"], 5)
        self.assertEqual(diag["summary"], "undefined-behavior")

        null_stderr = (
            "cwe476.c:18:10: runtime error: load of null pointer of type 'int'\n"
        )
        detected, err_type, _ = tool.parse_diagnostics(null_stderr)
        self.assertTrue(detected)
        self.assertEqual(err_type, "null-pointer-dereference")

        overflow_stderr = (
            "cwe190.c:9:14: runtime error: signed integer overflow: "
            "2147483647 + 1 cannot be represented in type 'int'\n"
        )
        detected, err_type, _ = tool.parse_diagnostics(overflow_stderr)
        self.assertTrue(detected)
        self.assertEqual(err_type, "signed-integer-overflow")

    def test_ubsan_run_outcomes_and_env(self) -> None:
        tool = UBSanTool(Compiler(), Executor())
        bad_case = TestCase(path=Path("cwe476.c"), cwe="CWE476", flavor=TestFlavor.BAD)
        stderr = "cwe476.c:15:5: runtime error: store to null pointer of type 'int'\n"

        with patch.object(
            tool.executor,
            "run",
            return_value=(1, "", stderr, ExecutionMetrics(exit_code=1)),
        ) as mock_run:
            result = tool.run(bad_case, Path("cwe476_bad_ubsan"))

        self.assertTrue(result.detected)
        self.assertEqual(result.outcome, DetectionOutcome.TRUE_POSITIVE)
        self.assertEqual(result.error_type, "null-pointer-dereference")
        self.assertIn("UBSAN_OPTIONS", mock_run.call_args.kwargs["env"])

        # Raw OS crash without UBSan output should not be misclassified as a UBSan detection
        with patch.object(
            tool.executor,
            "run",
            return_value=(-11, "", "", ExecutionMetrics(exit_code=-11)),
        ):
            crash_result = tool.run(bad_case, Path("cwe476_bad_ubsan"))

        self.assertFalse(crash_result.detected)
        self.assertEqual(crash_result.outcome, DetectionOutcome.FALSE_NEGATIVE)

    def test_clang_tidy_compile_validates_source_file(self) -> None:
        tool = ClangTidyTool(Compiler(), Executor())
        with tempfile.TemporaryDirectory() as tmp_dir:
            src = Path(tmp_dir) / "sample.c"
            src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            tc = TestCase(path=src, cwe="CWE415", flavor=TestFlavor.BAD)
            self.assertEqual(tool.compile(tc, Path(tmp_dir)), src)

            missing = TestCase(path=Path(tmp_dir) / "missing.c", cwe="CWE415", flavor=TestFlavor.BAD)
            with self.assertRaises(CompilationError):
                tool.compile(missing, Path(tmp_dir))

    def test_clang_tidy_missing_binary_returns_error(self) -> None:
        tool = ClangTidyTool(Compiler(), Executor())
        tc = TestCase(path=Path("cwe415.c"), cwe="CWE415", flavor=TestFlavor.BAD)
        with patch.object(tool, "clang_tidy_bin", None):
            result = tool.run(tc, tc.path)

        self.assertFalse(result.detected)
        self.assertEqual(result.outcome, DetectionOutcome.ERROR)
        self.assertEqual(result.error_type, "CLANG_TIDY_NOT_FOUND")

    def test_clang_tidy_build_command_c_and_cpp(self) -> None:
        tool = ClangTidyTool(Compiler(), Executor())
        with patch.object(tool, "clang_tidy_bin", "/usr/bin/clang-tidy"):
            c_case = TestCase(path=Path("case.c"), cwe="CWE415", flavor=TestFlavor.GOOD)
            c_cmd = tool.build_command(c_case)
            self.assertEqual(c_cmd[0], "/usr/bin/clang-tidy")
            self.assertIn("--", c_cmd)
            self.assertIn("-x", c_cmd)
            self.assertIn("c", c_cmd)
            self.assertIn("-DRUN_GOOD", c_cmd)
            self.assertIn("-URUN_BAD", c_cmd)

            cpp_case = TestCase(path=Path("case.cpp"), cwe="CWE416", flavor=TestFlavor.BAD)
            cpp_cmd = tool.build_command(cpp_case)
            self.assertIn("c++", cpp_cmd)
            self.assertIn("-std=c++14", cpp_cmd)
            self.assertIn("-DRUN_BAD", cpp_cmd)
            self.assertIn("-URUN_GOOD", cpp_cmd)

    def test_clang_tidy_parse_diagnostics_and_leak_filtering(self) -> None:
        tool = ClangTidyTool(Compiler(), Executor())

        double_free_output = (
            "/workspace/benchmark/synthetic/cwe415_double_free.c:16:5: warning: "
            "Attempt to free released memory [clang-analyzer-unix.Malloc]\n"
            "    free(ptr);\n"
            "    ^\n"
        )
        detected, err_type, diag, has_err = tool.parse_diagnostics(
            double_free_output,
            target_sources=[Path("/workspace/benchmark/synthetic/cwe415_double_free.c")],
        )
        self.assertTrue(detected)
        self.assertFalse(has_err)
        self.assertEqual(err_type, "clang-analyzer-unix.Malloc")
        self.assertEqual(diag["line"], 16)
        self.assertEqual(diag["column"], 5)
        self.assertEqual(diag["checks_triggered"], ["clang-analyzer-unix.Malloc"])

        # Leak-only warning should not become a False Positive on good flavor
        leak_output = (
            "/workspace/benchmark/juliet/testcases/CWE416/case.c:22:1: warning: "
            "Potential leak of memory pointed to by 'data' [clang-analyzer-unix.Malloc]\n"
        )
        detected, err_type, diag, has_err = tool.parse_diagnostics(
            leak_output,
            target_sources=[Path("/workspace/benchmark/juliet/testcases/CWE416/case.c")],
        )
        self.assertFalse(detected)
        self.assertFalse(has_err)
        self.assertEqual(err_type, "MEMORY_LEAK")
        self.assertEqual(len(diag["leak_warnings"]), 1)

        # Warnings inside testcasesupport/io.c must be ignored
        support_output = (
            "/workspace/benchmark/juliet/testcasesupport/io.c:44:5: warning: "
            "Dereference of null pointer [clang-analyzer-core.NullDereference]\n"
        )
        detected, err_type, _, has_err = tool.parse_diagnostics(
            support_output,
            target_sources=[Path("/workspace/benchmark/juliet/testcases/CWE416/case.c")],
        )
        self.assertFalse(detected)
        self.assertFalse(has_err)
        self.assertIsNone(err_type)

    def test_clang_tidy_run_analysis_error_becomes_error_outcome(self) -> None:
        tool = ClangTidyTool(Compiler(), Executor())
        tc = TestCase(path=Path("broken.c"), cwe="CWE121", flavor=TestFlavor.BAD)
        err_out = "broken.c:1:10: error: 'missing.h' file not found [clang-diagnostic-error]\n"

        with (
            patch.object(tool, "clang_tidy_bin", "/usr/bin/clang-tidy"),
            patch.object(
                tool.executor,
                "run",
                return_value=(1, err_out, "", ExecutionMetrics(exit_code=1)),
            ),
        ):
            result = tool.run(tc, tc.path)

        self.assertFalse(result.detected)
        self.assertEqual(result.outcome, DetectionOutcome.ERROR)
        self.assertEqual(result.error_type, "CLANG_TIDY_ANALYSIS_ERROR")

    def test_cppcheck_missing_binary_returns_error(self) -> None:
        tool = CppcheckTool(Compiler(), Executor())
        tc = TestCase(path=Path("cwe416.c"), cwe="CWE416", flavor=TestFlavor.BAD)
        with patch.object(tool, "cppcheck_bin", None):
            result = tool.run(tc, tc.path)

        self.assertFalse(result.detected)
        self.assertEqual(result.outcome, DetectionOutcome.ERROR)
        self.assertEqual(result.error_type, "CPPCHECK_NOT_FOUND")

    def test_cppcheck_build_command_c_and_cpp(self) -> None:
        tool = CppcheckTool(Compiler(), Executor())
        with patch.object(tool, "cppcheck_bin", "/usr/bin/cppcheck"):
            c_case = TestCase(path=Path("case.c"), cwe="CWE415", flavor=TestFlavor.BAD)
            cmd = tool.build_command(c_case)
            self.assertIn("--enable=warning", cmd)
            self.assertIn("--xml", cmd)
            self.assertIn("--language=c", cmd)
            self.assertIn("-DRUN_BAD", cmd)
            self.assertIn("-URUN_GOOD", cmd)

            cpp_case = TestCase(path=Path("case.cpp"), cwe="CWE416", flavor=TestFlavor.GOOD)
            cpp_cmd = tool.build_command(cpp_case)
            self.assertIn("--language=c++", cpp_cmd)
            self.assertIn("-DRUN_GOOD", cpp_cmd)
            self.assertIn("-URUN_BAD", cpp_cmd)

    def test_cppcheck_parse_xml_diagnostics_filters_leaks_and_style(self) -> None:
        tool = CppcheckTool(Compiler(), Executor())
        sample_xml = """<?xml version="1.0" encoding="UTF-8"?>
<results version="2">
    <cppcheck version="2.13.0"/>
    <errors>
        <error id="doubleFree" severity="error" msg="Memory pointed to by 'ptr' is freed twice." cwe="415">
            <location file="benchmark/synthetic/cwe415_double_free.c" line="16" column="5"/>
        </error>
        <error id="unusedFunction" severity="style" msg="The function 'helper' is never used.">
            <location file="benchmark/synthetic/cwe415_double_free.c" line="1" column="1"/>
        </error>
    </errors>
</results>
"""
        detected, err_type, diag, has_err = tool.parse_diagnostics(
            sample_xml,
            target_sources=[Path("benchmark/synthetic/cwe415_double_free.c")],
        )
        self.assertTrue(detected)
        self.assertFalse(has_err)
        self.assertEqual(err_type, "doubleFree")
        self.assertEqual(diag["cwe"], "415")
        self.assertEqual(diag["line"], 16)
        self.assertEqual(diag["column"], 5)
        self.assertEqual(diag["findings_count"], 1)

        # Leak-only XML should not trigger detection on good variant
        leak_xml = """<?xml version="1.0" encoding="UTF-8"?>
<results version="2">
    <cppcheck version="2.13.0"/>
    <errors>
        <error id="memleak" severity="error" msg="Memory leak: data" cwe="401">
            <location file="good.c" line="19" column="1"/>
        </error>
        <error id="checkersReport" severity="information" msg="Active checkers: 100/500"/>
    </errors>
</results>
"""
        detected, err_type, diag, has_err = tool.parse_diagnostics(
            leak_xml,
            target_sources=[Path("good.c")],
        )
        self.assertFalse(detected)
        self.assertFalse(has_err)
        self.assertEqual(err_type, "MEMORY_LEAK")
        self.assertEqual(len(diag["leak_warnings"]), 1)

        # Syntax error XML should be flagged as analysis error
        syntax_xml = """<?xml version="1.0" encoding="UTF-8"?>
<results version="2">
    <errors>
        <error id="syntaxError" severity="error" msg="syntax error">
            <location file="broken.c" line="2" column="1"/>
        </error>
    </errors>
</results>
"""
        detected, err_type, _, has_err = tool.parse_diagnostics(
            syntax_xml,
            target_sources=[Path("broken.c")],
        )
        self.assertFalse(detected)
        self.assertTrue(has_err)
        self.assertEqual(err_type, "CPPCHECK_ANALYSIS_ERROR")

    def test_cppcheck_run_executes_and_evaluates_outcomes(self) -> None:
        tool = CppcheckTool(Compiler(), Executor())
        bad_case = TestCase(path=Path("cwe416_uaf.c"), cwe="CWE416", flavor=TestFlavor.BAD)
        uaf_xml = """<?xml version="1.0" encoding="UTF-8"?>
<results version="2">
    <errors>
        <error id="deallocuse" severity="error" msg="Dereferencing 'ptr' after it is deallocated / released" cwe="416">
            <location file="cwe416_uaf.c" line="20" column="5"/>
        </error>
    </errors>
</results>
"""
        with (
            patch.object(tool, "cppcheck_bin", "/usr/bin/cppcheck"),
            patch.object(
                tool.executor,
                "run",
                return_value=(0, "", uaf_xml, ExecutionMetrics(exit_code=0)),
            ),
        ):
            result = tool.run(bad_case, bad_case.path)

        self.assertTrue(result.detected)
        self.assertEqual(result.outcome, DetectionOutcome.TRUE_POSITIVE)
        self.assertEqual(result.error_type, "deallocuse")

    def test_analysis_pipeline_handles_all_six_tools(self) -> None:
        tools_and_detections = (
            ("native", False, 0.01, 2000),
            ("asan", True, 0.03, 18000),
            ("ubsan", False, 0.015, 3000),
            ("valgrind", True, 0.40, 45000),
            ("clang-tidy", True, 0.35, 95000),
            ("cppcheck", True, 0.08, 22000),
        )
        rows = [
            {
                "tool_name": tool_name,
                "testcase_id": "cwe415_double_free.c",
                "cwe": "CWE415",
                "flavor": "bad",
                "stdin_data": "",
                "detected": detected,
                "outcome": "TP" if detected else "FN",
                "repetition": 1,
                "metrics": {
                    "wall_clock_time_s": wall_time,
                    "user_time_s": wall_time * 0.8,
                    "sys_time_s": wall_time * 0.1,
                    "peak_rss_kb": peak_rss,
                },
            }
            for tool_name, detected, wall_time, peak_rss in tools_and_detections
        ]

        summary = analyze_results(rows)
        self.assertEqual(
            set(summary["by_tool"].keys()),
            {"native", "asan", "ubsan", "valgrind", "clang-tidy", "cppcheck"},
        )
        self.assertEqual(summary["by_tool"]["asan"]["tool_type"], "dynamic")
        self.assertEqual(summary["by_tool"]["ubsan"]["tool_type"], "dynamic")
        self.assertEqual(summary["by_tool"]["clang-tidy"]["tool_type"], "static")
        self.assertEqual(summary["by_tool"]["cppcheck"]["tool_type"], "static")

        # Paired runtime overhead vs native includes only dynamic tools
        self.assertEqual(
            summary["overhead_vs_native"]["excluded_static_tools"],
            ["clang-tidy", "cppcheck"],
        )
        bad_overhead = summary["overhead_vs_native"]["by_flavor"]["bad"]["wall_clock_time_s"][
            "by_tool"
        ]
        self.assertEqual(set(bad_overhead.keys()), {"asan", "ubsan", "valgrind"})
        self.assertNotIn("clang-tidy", bad_overhead)
        self.assertNotIn("cppcheck", bad_overhead)
        self.assertAlmostEqual(bad_overhead["ubsan"]["slowdown_factor"]["average"], 1.5)

        # Static tools report build/CI-time analysis cost separately
        static_bad = summary["static_analysis_cost"]["by_flavor"]["bad"]["by_tool"]
        self.assertEqual(set(static_bad.keys()), {"clang-tidy", "cppcheck"})
        self.assertAlmostEqual(
            static_bad["cppcheck"]["performance"]["wall_clock_time_s"]["average"], 0.08
        )
        self.assertEqual(
            static_bad["clang-tidy"]["performance"]["peak_rss_kb"]["average"], 95000
        )

        # End-to-end chart generation creates static_analysis_cost.png
        with tempfile.TemporaryDirectory() as tmp_dir:
            input_json = Path(tmp_dir) / "results.json"
            output_dir = Path(tmp_dir) / "analysis"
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
            input_json.write_text(json.dumps(json_rows), encoding="utf-8")
            generate_analysis(input_json, output_dir)
            self.assertTrue((output_dir / "performance/performance.png").is_file())
            self.assertTrue((output_dir / "performance/static_analysis_cost.png").is_file())

    def test_package_results_creates_clean_zip_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            results_dir = root / "results"
            (results_dir / "csv").mkdir(parents=True)
            (results_dir / "json").mkdir(parents=True)
            (results_dir / "analysis" / "detection").mkdir(parents=True)

            (results_dir / "csv" / "run.csv").write_text("a,b\n1,2\n", encoding="utf-8")
            (results_dir / "json" / "run.json").write_text("[]\n", encoding="utf-8")
            (results_dir / "analysis" / "summary.json").write_text("{}\n", encoding="utf-8")
            (results_dir / "analysis" / "detection" / "rates.png").write_bytes(b"png")
            (results_dir / ".DS_Store").write_bytes(b"junk")
            (results_dir / ".gitkeep").write_text("", encoding="utf-8")
            (results_dir / "old.zip").write_bytes(b"zip")

            full_zip, count, size = Reporter.package_results(
                results_dir / "bundle",
                results_dir=results_dir,
            )
            self.assertEqual(full_zip.suffix, ".zip")
            self.assertEqual(count, 4)
            self.assertGreater(size, 0)
            with zipfile.ZipFile(full_zip) as zf:
                names = set(zf.namelist())
            self.assertEqual(
                names,
                {
                    "csv/run.csv",
                    "json/run.json",
                    "analysis/summary.json",
                    "analysis/detection/rates.png",
                },
            )

            # Excluding raw JSON keeps CSV + summary.json + PNG charts
            light_zip, light_count, _ = Reporter.package_results(
                root / "light.zip",
                results_dir=results_dir,
                include_raw_json=False,
            )
            self.assertEqual(light_count, 3)
            with zipfile.ZipFile(light_zip) as zf:
                self.assertNotIn("json/run.json", zf.namelist())

            # Explicit mode packages only selected paths
            explicit_zip, explicit_count, _ = Reporter.package_results(
                root / "explicit.zip",
                csv_path=results_dir / "csv" / "run.csv",
                analysis_dir=results_dir / "analysis",
            )
            self.assertEqual(explicit_count, 3)
            with zipfile.ZipFile(explicit_zip) as zf:
                self.assertEqual(
                    set(zf.namelist()),
                    {
                        "csv/run.csv",
                        "analysis/summary.json",
                        "analysis/detection/rates.png",
                    },
                )


if __name__ == "__main__":
    unittest.main()
