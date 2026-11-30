import logging
import re
import shutil
from pathlib import Path
from typing import Any

from runner.framework.compiler import CompilationError, Compiler
from runner.framework.executor import Executor
from runner.framework.models import DetectionOutcome, TestCase, ToolResult
from runner.tools.base import ToolAdapter

logger = logging.getLogger("tools.clang_tidy")


class ClangTidyTool(ToolAdapter):
    """Clang-Tidy static analyzer driver and diagnostic parser."""

    DEFAULT_CHECKS = (
        "-*,"
        "clang-analyzer-core.*,"
        "clang-analyzer-cplusplus.NewDelete,"
        "clang-analyzer-unix.Malloc,"
        "clang-analyzer-unix.cstring.*,"
        "clang-analyzer-security.ArrayBound,"
        "clang-analyzer-alpha.security.ArrayBoundV2,"
        "clang-analyzer-alpha.unix.cstring.OutOfBounds,"
        "bugprone-use-after-move,"
        "bugprone-dangling-handle,"
        "bugprone-string-integer-assignment,"
        "clang-diagnostic-array-bounds,"
        "clang-diagnostic-fortify-source,"
        "clang-diagnostic-free-nonheap-object,"
        "clang-diagnostic-return-stack-address,"
        "clang-diagnostic-dangling,"
        "clang-diagnostic-uninitialized,"
        "clang-diagnostic-null-dereference,"
        "-clang-analyzer-deadcode.*,"
        "-clang-analyzer-cplusplus.NewDeleteLeaks,"
        "-clang-analyzer-security.insecureAPI.*"
    )

    DIAG_REGEX = re.compile(
        r"^(?P<file>.+?):(?P<line>\d+):(?P<column>\d+):\s+"
        r"(?P<severity>warning|error):\s+(?P<message>.+?)\s+\[(?P<check>[^\]]+)\]\s*$",
        re.MULTILINE,
    )
    LEAK_MESSAGE_REGEX = re.compile(
        r"(?:potential\s+)?(?:leak of memory|memory leak)",
        re.IGNORECASE,
    )
    HOMEBREW_FALLBACK_PATHS = (
        Path("/opt/homebrew/opt/llvm/bin/clang-tidy"),
        Path("/usr/local/opt/llvm/bin/clang-tidy"),
    )

    def __init__(
        self,
        compiler: Compiler,
        executor: Executor,
        checks: str | None = None,
    ) -> None:
        super().__init__(name="clang-tidy", compiler=compiler, executor=executor)
        self.checks = checks or self.DEFAULT_CHECKS
        self.clang_tidy_bin = self._resolve_binary()

    @classmethod
    def _resolve_binary(cls) -> str | None:
        found = shutil.which("clang-tidy")
        if found:
            return found
        for candidate in cls.HOMEBREW_FALLBACK_PATHS:
            if candidate.is_file():
                return str(candidate)
        return None

    def compile(self, test_case: TestCase, output_dir: Path) -> Path:
        """Static analysis does not produce a binary; verify source file exists."""
        if not test_case.path.is_file():
            raise CompilationError(f"Source file not found: {test_case.path}")
        return test_case.path

    def build_command(self, test_case: TestCase) -> list[str]:
        if not self.clang_tidy_bin:
            raise ValueError("clang-tidy binary is not configured")

        defines, undefines, include_dirs, target_sources = self.get_static_analysis_params(
            test_case
        )
        is_cpp = self.is_cpp_testcase(target_sources)

        cmd: list[str] = [
            self.clang_tidy_bin,
            f"--checks={self.checks}",
            *[str(src) for src in target_sources],
            "--",
        ]
        if is_cpp:
            cmd.extend(["-x", "c++", "-std=c++14", "-Wno-deprecated", "-Wno-macro-redefined"])
        else:
            cmd.extend(["-x", "c"])

        for define in defines:
            cmd.append(f"-D{define}")
        for undefine in undefines:
            cmd.append(f"-U{undefine}")
        for inc in include_dirs:
            cmd.append(f"-I{inc}")

        return cmd

    def run(self, test_case: TestCase, binary_path: Path) -> ToolResult:
        if not self.clang_tidy_bin:
            logger.warning("clang-tidy binary not found in PATH.")
            return ToolResult(
                tool_name=self.name,
                test_case=test_case,
                detected=False,
                outcome=DetectionOutcome.ERROR,
                raw_stderr=(
                    "clang-tidy is not installed or not available in PATH "
                    "(install clang-tidy / llvm or run inside the Docker container)."
                ),
                error_type="CLANG_TIDY_NOT_FOUND",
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

        combined = f"{stdout}\n{stderr}" if stderr else stdout
        detected, error_type, diagnostics, has_analysis_error = self.parse_diagnostics(
            combined,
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
                error_type="CLANG_TIDY_ANALYSIS_ERROR",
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

    def parse_diagnostics(
        self,
        output: str,
        target_sources: list[Path] | None = None,
    ) -> tuple[bool, str | None, dict[str, Any], bool]:
        diagnostics: dict[str, Any] = {}
        findings: list[dict[str, Any]] = []
        leak_warnings: list[dict[str, Any]] = []
        analysis_errors: list[dict[str, Any]] = []

        for match in self.DIAG_REGEX.finditer(output):
            file_str = match.group("file").strip()
            severity = match.group("severity").strip().lower()
            message = match.group("message").strip()
            check = match.group("check").strip()
            entry: dict[str, Any] = {
                "file": file_str,
                "line": int(match.group("line")),
                "column": int(match.group("column")),
                "severity": severity,
                "message": message,
                "check": check,
            }

            if severity == "error" and check == "clang-diagnostic-error":
                analysis_errors.append(entry)
                continue

            if not self._is_target_file(file_str, target_sources):
                continue

            if check == "clang-analyzer-unix.Malloc" and self.LEAK_MESSAGE_REGEX.search(message):
                leak_warnings.append(entry)
                continue

            findings.append(entry)

        if analysis_errors:
            diagnostics["analysis_errors"] = analysis_errors

        if leak_warnings:
            diagnostics["leak_warnings"] = leak_warnings

        if findings:
            primary = findings[0]
            error_type = str(primary["check"])
            diagnostics["error_type"] = error_type
            diagnostics["message"] = primary["message"]
            diagnostics["file"] = primary["file"]
            diagnostics["line"] = primary["line"]
            diagnostics["column"] = primary["column"]
            diagnostics["findings_count"] = len(findings)
            diagnostics["checks_triggered"] = sorted({str(f["check"]) for f in findings})
            diagnostics["findings"] = findings
            return True, error_type, diagnostics, False

        if analysis_errors:
            return False, "CLANG_TIDY_ANALYSIS_ERROR", diagnostics, True

        if leak_warnings:
            return False, "MEMORY_LEAK", diagnostics, False

        return False, None, diagnostics, False
