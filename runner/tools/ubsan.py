import logging
import re
from pathlib import Path
from typing import Any

from runner.framework.compiler import Compiler
from runner.framework.executor import Executor
from runner.framework.models import DetectionOutcome, TestCase, ToolResult
from runner.tools.base import ToolAdapter

logger = logging.getLogger("tools.ubsan")


class UBSanTool(ToolAdapter):
    """UndefinedBehaviorSanitizer (UBSan) instrumentation and diagnostic parser."""

    UBSAN_ERROR_REGEX = re.compile(
        r"^(?P<file>[^:\n]+):(?P<line>\d+):(?P<column>\d+):\s+runtime error:\s+(?P<message>.+)$",
        re.MULTILINE,
    )
    UBSAN_SUMMARY_REGEX = re.compile(
        r"SUMMARY:\s+UndefinedBehaviorSanitizer:\s+(?P<summary>[^\s]+)",
        re.IGNORECASE,
    )

    ERROR_CATEGORY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"out of bounds", re.IGNORECASE), "index-out-of-bounds"),
        (
            re.compile(r"null pointer passed as argument", re.IGNORECASE),
            "null-pointer-passed-as-argument",
        ),
        (
            re.compile(
                r"(?:load of|store to|member access within|reference binding to)\s+null pointer",
                re.IGNORECASE,
            ),
            "null-pointer-dereference",
        ),
        (
            re.compile(
                r"(?:applying (?:non-zero|zero) offset.*null pointer|pointer index expression.*overflowed|addition of unsigned offset)",
                re.IGNORECASE,
            ),
            "pointer-overflow",
        ),
        (re.compile(r"signed integer overflow", re.IGNORECASE), "signed-integer-overflow"),
        (re.compile(r"misaligned address", re.IGNORECASE), "misaligned-address"),
        (re.compile(r"division by zero", re.IGNORECASE), "division-by-zero"),
        (re.compile(r"shift (?:exponent|base)", re.IGNORECASE), "invalid-shift"),
        (
            re.compile(r"outside the range of representable values", re.IGNORECASE),
            "float-cast-overflow",
        ),
        (re.compile(r"variable length array bound", re.IGNORECASE), "vla-bound-not-positive"),
        (re.compile(r"load of value .*, which is not a valid value", re.IGNORECASE), "invalid-value-load"),
    )

    def __init__(self, compiler: Compiler, executor: Executor) -> None:
        super().__init__(name="ubsan", compiler=compiler, executor=executor)

    def compile(self, test_case: TestCase, output_dir: Path) -> Path:
        out_bin = output_dir / f"{test_case.path.stem}_{test_case.flavor.value}_ubsan"
        defines, include_dirs, extra_sources = self.get_compilation_params(test_case)

        ubsan_flags = [
            "-fsanitize=undefined",
            "-fno-sanitize-recover=all",
            "-fno-omit-frame-pointer",
            "-g",
            "-O0",
        ]
        return self.compiler.compile(
            source_path=test_case.path,
            output_binary=out_bin,
            extra_flags=ubsan_flags,
            defines=defines,
            include_dirs=include_dirs,
            extra_sources=extra_sources,
        )

    def run(self, test_case: TestCase, binary_path: Path) -> ToolResult:
        env = {
            "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1:color=never",
        }
        exit_code, stdout, stderr, metrics = self.executor.run(
            [str(binary_path)],
            env=env,
            stdin_data=self.get_stdin_data(test_case),
        )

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

        detected, error_type, diagnostics = self.parse_diagnostics(stderr)

        if not detected and exit_code != 0 and (
            "UndefinedBehaviorSanitizer" in stderr or "runtime error:" in stderr
        ):
            detected = True
            error_type = "UNKNOWN_UBSAN_ERROR"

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

    def _classify_message(self, message: str) -> str:
        for pattern, category in self.ERROR_CATEGORY_PATTERNS:
            if pattern.search(message):
                return category
        head = message.split(":", 1)[0].strip()
        return head if head else "undefined-behavior"

    def parse_diagnostics(self, stderr: str) -> tuple[bool, str | None, dict[str, Any]]:
        diagnostics: dict[str, Any] = {}
        matches = list(self.UBSAN_ERROR_REGEX.finditer(stderr))

        summary_match = self.UBSAN_SUMMARY_REGEX.search(stderr)
        if summary_match:
            diagnostics["summary"] = summary_match.group("summary")

        if not matches:
            if summary_match:
                error_type = summary_match.group("summary")
                diagnostics["error_type"] = error_type
                return True, error_type, diagnostics
            return False, None, diagnostics

        findings = [
            {
                "file": match.group("file").strip(),
                "line": int(match.group("line")),
                "column": int(match.group("column")),
                "message": match.group("message").strip(),
                "category": self._classify_message(match.group("message").strip()),
            }
            for match in matches
        ]
        primary = findings[0]
        error_type = str(primary["category"])

        diagnostics["error_type"] = error_type
        diagnostics["message"] = primary["message"]
        diagnostics["file"] = primary["file"]
        diagnostics["line"] = primary["line"]
        diagnostics["column"] = primary["column"]
        diagnostics["findings_count"] = len(findings)
        diagnostics["findings"] = findings

        return True, error_type, diagnostics
