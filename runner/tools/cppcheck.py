import logging
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from runner.framework.compiler import CompilationError, Compiler
from runner.framework.executor import Executor
from runner.framework.models import DetectionOutcome, TestCase, ToolResult
from runner.tools.base import ToolAdapter

logger = logging.getLogger("tools.cppcheck")


class CppcheckTool(ToolAdapter):
    """Cppcheck static analysis runner and XML diagnostic parser."""

    RELEVANT_SEVERITIES = frozenset({"error", "warning"})
    IGNORED_ERROR_IDS = frozenset(
        {
            "missingInclude",
            "missingIncludeSystem",
            "checkersReport",
            "normalCheckLevelMaxBranches",
            "toomanyconfigs",
            "unmatchedSuppression",
            "unusedFunction",
        }
    )
    ANALYSIS_ERROR_IDS = frozenset({"syntaxError", "internalAstError", "preprocessorErrorDirective"})
    LEAK_ERROR_IDS = frozenset(
        {
            "memleak",
            "memleakOnRealloc",
            "resourceLeak",
            "leakNoVarFunctionCall",
            "leakReturnValNotUsed",
        }
    )

    def __init__(self, compiler: Compiler, executor: Executor) -> None:
        super().__init__(name="cppcheck", compiler=compiler, executor=executor)
        self.cppcheck_bin = shutil.which("cppcheck")

    def compile(self, test_case: TestCase, output_dir: Path) -> Path:
        """Static analysis does not produce a binary; verify source file exists."""
        if not test_case.path.is_file():
            raise CompilationError(f"Source file not found: {test_case.path}")
        return test_case.path

    def build_command(self, test_case: TestCase) -> list[str]:
        if not self.cppcheck_bin:
            raise ValueError("cppcheck binary is not configured")

        defines, undefines, include_dirs, target_sources = self.get_static_analysis_params(
            test_case
        )
        is_cpp = self.is_cpp_testcase(target_sources)

        cmd: list[str] = [
            self.cppcheck_bin,
            "--enable=warning",
            "--xml",
            "--quiet",
            "--suppress=missingIncludeSystem",
            "--suppress=unusedFunction",
            "--language=c++" if is_cpp else "--language=c",
        ]
        for define in defines:
            cmd.append(f"-D{define}")
        for undefine in undefines:
            cmd.append(f"-U{undefine}")
        for inc in include_dirs:
            cmd.append(f"-I{inc}")
        cmd.extend(str(src) for src in target_sources)
        return cmd

    def run(self, test_case: TestCase, binary_path: Path) -> ToolResult:
        if not self.cppcheck_bin:
            logger.warning("cppcheck binary not found in PATH.")
            return ToolResult(
                tool_name=self.name,
                test_case=test_case,
                detected=False,
                outcome=DetectionOutcome.ERROR,
                raw_stderr=(
                    "cppcheck is not installed or not available in PATH "
                    "(install cppcheck or run inside the Docker container)."
                ),
                error_type="CPPCHECK_NOT_FOUND",
            )

        _, _, _, target_sources = self.get_static_analysis_params(test_case)
        cmd = self.build_command(test_case)
        exit_code, stdout, stderr, metrics = self.executor.run(cmd)

        if metrics.timed_out:
            return ToolResult(
                tool_name=self.name,
                test_case=test_case,
                detected=False,
                outcome=DetectionOutcome.ERROR,
                raw_stdout=stdout,
                raw_stderr=stderr,
                error_type="EXECUTION_TIMEOUT",
                metrics=metrics,
            )

        xml_payload = stderr if "<results" in stderr else stdout
        detected, error_type, diagnostics, has_analysis_error = self.parse_diagnostics(
            xml_payload,
            target_sources=target_sources,
        )

        if has_analysis_error or (exit_code != 0 and not detected):
            return ToolResult(
                tool_name=self.name,
                test_case=test_case,
                detected=False,
                outcome=DetectionOutcome.ERROR,
                raw_stdout=stdout,
                raw_stderr=stderr or stdout,
                error_type="CPPCHECK_ANALYSIS_ERROR",
                diagnostics=diagnostics,
                metrics=metrics,
            )

        return ToolResult(
            tool_name=self.name,
            test_case=test_case,
            detected=detected,
            outcome=self.evaluate_outcome(test_case, detected),
            raw_stdout=stdout,
            raw_stderr=stderr,
            error_type=error_type,
            diagnostics=diagnostics,
            metrics=metrics,
        )

    @staticmethod
    def _is_target_file(diag_file: str, target_sources: list[Path] | None) -> bool:
        if not diag_file:
            return True
        diag_path = Path(diag_file)
        if "testcasesupport" in diag_path.parts:
            return False
        if not target_sources:
            return True

        target_names = {src.name for src in target_sources}
        target_resolved = {src.resolve() for src in target_sources if src.exists()}
        if diag_path.name in target_names:
            return True
        try:
            return diag_path.resolve() in target_resolved
        except OSError:
            return False

    @staticmethod
    def _extract_xml(text: str) -> str | None:
        xml_start = text.find("<?xml")
        if xml_start == -1:
            xml_start = text.find("<results")
        if xml_start == -1:
            return None
        xml_end = text.rfind("</results>")
        if xml_end == -1:
            return text[xml_start:]
        return text[xml_start : xml_end + len("</results>")]

    def parse_diagnostics(
        self,
        xml_output: str,
        target_sources: list[Path] | None = None,
    ) -> tuple[bool, str | None, dict[str, Any], bool]:
        diagnostics: dict[str, Any] = {}
        xml_text = self._extract_xml(xml_output)
        if not xml_text:
            if xml_output.strip():
                diagnostics["parse_error"] = "No cppcheck XML payload found"
                return False, "CPPCHECK_ANALYSIS_ERROR", diagnostics, True
            return False, None, diagnostics, False

        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            diagnostics["parse_error"] = str(exc)
            return False, "CPPCHECK_ANALYSIS_ERROR", diagnostics, True

        findings: list[dict[str, Any]] = []
        leak_warnings: list[dict[str, Any]] = []
        analysis_errors: list[dict[str, Any]] = []

        errors_node = root.find("errors")
        if errors_node is not None:
            for error_el in errors_node.findall("error"):
                error_id = (error_el.attrib.get("id") or "").strip()
                severity = (error_el.attrib.get("severity") or "").strip().lower()
                message = (error_el.attrib.get("msg") or "").strip()
                cwe = (error_el.attrib.get("cwe") or "").strip() or None

                location_el = error_el.find("location")
                file_str = (
                    location_el.attrib.get("file", "")
                    if location_el is not None
                    else error_el.attrib.get("file0", "")
                ).strip()
                line_val = (
                    int(location_el.attrib["line"])
                    if location_el is not None and location_el.attrib.get("line", "").isdigit()
                    else None
                )
                col_val = (
                    int(location_el.attrib["column"])
                    if location_el is not None and location_el.attrib.get("column", "").isdigit()
                    else None
                )

                entry: dict[str, Any] = {
                    "id": error_id,
                    "severity": severity,
                    "message": message,
                    "cwe": cwe,
                    "file": file_str,
                    "line": line_val,
                    "column": col_val,
                }

                if error_id in self.ANALYSIS_ERROR_IDS:
                    analysis_errors.append(entry)
                    continue

                if error_id in self.IGNORED_ERROR_IDS:
                    continue

                if severity not in self.RELEVANT_SEVERITIES:
                    continue

                if not self._is_target_file(file_str, target_sources):
                    continue

                if error_id in self.LEAK_ERROR_IDS:
                    leak_warnings.append(entry)
                    continue

                findings.append(entry)

        if analysis_errors:
            diagnostics["analysis_errors"] = analysis_errors

        if leak_warnings:
            diagnostics["leak_warnings"] = leak_warnings

        if findings:
            primary = findings[0]
            error_type = str(primary["id"]) or "UNKNOWN_CPPCHECK_ERROR"
            diagnostics["error_type"] = error_type
            diagnostics["message"] = primary["message"]
            if primary["cwe"] is not None:
                diagnostics["cwe"] = primary["cwe"]
            diagnostics["file"] = primary["file"]
            if primary["line"] is not None:
                diagnostics["line"] = primary["line"]
            if primary["column"] is not None:
                diagnostics["column"] = primary["column"]
            diagnostics["findings_count"] = len(findings)
            diagnostics["error_ids"] = sorted({str(f["id"]) for f in findings if f["id"]})
            diagnostics["findings"] = findings
            return True, error_type, diagnostics, False

        if analysis_errors:
            return False, "CPPCHECK_ANALYSIS_ERROR", diagnostics, True

        if leak_warnings:
            return False, "MEMORY_LEAK", diagnostics, False

        return False, None, diagnostics, False
