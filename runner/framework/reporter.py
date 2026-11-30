import csv
import json
import logging
import zipfile
from collections import defaultdict
from pathlib import Path
from statistics import mean, median
from typing import Any, Dict, List, Optional

from runner.framework.models import DetectionOutcome, ToolResult

logger = logging.getLogger("framework.reporter")

IGNORED_ARCHIVE_NAMES = frozenset({".DS_Store", ".gitkeep", "Thumbs.db"})

LEAK_KINDS = (
    "definitely_lost",
    "indirectly_lost",
    "possibly_lost",
    "still_reachable",
    "suppressed",
)


class Reporter:
    """Handles structured reporting in JSON, CSV, and formatted text."""

    @staticmethod
    def export_json(results: List[ToolResult], output_file: Path) -> None:
        """Exports full benchmark results to a formatted JSON file."""
        output_file.parent.mkdir(parents=True, exist_ok=True)
        data = [r.to_dict() for r in results]
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        logger.info("JSON report saved to: %s", output_file)

    @staticmethod
    def export_csv(results: List[ToolResult], output_file: Path) -> None:
        """Exports flat benchmark metrics to a CSV file."""
        output_file.parent.mkdir(parents=True, exist_ok=True)

        fieldnames = [
            "tool_name",
            "testcase",
            "testcase_path",
            "cwe",
            "flavor",
            "stdin_data",
            "detected",
            "outcome",
            "error_type",
            "wall_clock_time_s",
            "user_time_s",
            "sys_time_s",
            "peak_rss_kb",
            "exit_code",
            "timed_out",
            "repetition",
            "used_for_classification",
            "tool_order",
            "planned_repetitions",
            "random_seed",
        ]
        fieldnames.extend(
            f"leak_{kind}_{measure}"
            for kind in LEAK_KINDS
            for measure in ("bytes", "blocks")
        )

        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in results:
                row: Dict[str, Any] = {
                    "tool_name": r.tool_name,
                    "testcase": r.test_case.path.name,
                    "testcase_path": str(r.test_case.path),
                    "cwe": r.test_case.cwe,
                    "flavor": r.test_case.flavor.value,
                    "stdin_data": r.test_case.stdin_data or "",
                    "detected": r.detected,
                    "outcome": r.outcome.value,
                    "error_type": r.error_type or "",
                    "wall_clock_time_s": f"{r.metrics.wall_clock_time_s:.5f}",
                    "user_time_s": f"{r.metrics.user_time_s:.5f}",
                    "sys_time_s": f"{r.metrics.sys_time_s:.5f}",
                    "peak_rss_kb": r.metrics.peak_rss_kb,
                    "exit_code": r.metrics.exit_code,
                    "timed_out": r.metrics.timed_out,
                    "repetition": r.repetition,
                    "used_for_classification": (
                        r.repetition == 1
                        and r.outcome != DetectionOutcome.ERROR
                    ),
                    "tool_order": r.tool_order,
                    "planned_repetitions": r.planned_repetitions,
                    "random_seed": r.random_seed,
                }
                leak_summary = r.diagnostics.get("leak_summary", {})
                if isinstance(leak_summary, dict):
                    for kind in LEAK_KINDS:
                        leak_counts = leak_summary.get(kind, {})
                        if isinstance(leak_counts, dict):
                            for measure in ("bytes", "blocks"):
                                row[f"leak_{kind}_{measure}"] = leak_counts.get(
                                    measure, ""
                                )
                writer.writerow(row)
        logger.info("CSV report saved to: %s", output_file)

    @staticmethod
    def print_summary(results: List[ToolResult]) -> None:
        """Prints a human-readable summary table to stdout."""
        header = f"{'Tool':<12} | {'CWE':<8} | {'Testcase':<24} | {'Flavor':<6} | {'Detected':<9} | {'Outcome':<6} | {'Time (s)':<10} | {'Peak RSS (KB)'}"
        separator = "-" * len(header)
        print("\n" + separator)
        print("EXPERIMENT EXECUTION SUMMARY")
        print(separator)
        print(header)
        print(separator)

        for r in results:
            peak_rss = (
                str(r.metrics.peak_rss_kb)
                if r.metrics.peak_rss_kb is not None
                else "N/A"
            )
            print(
                f"{r.tool_name:<12} | "
                f"{r.test_case.cwe:<8} | "
                f"{r.test_case.path.stem:<24} | "
                f"{r.test_case.flavor.value:<6} | "
                f"{str(r.detected):<9} | "
                f"{r.outcome.value:<6} | "
                f"{r.metrics.wall_clock_time_s:<10.4f} | "
                f"{peak_rss}"
            )
        print(separator + "\n")

    @staticmethod
    def print_benchmark_summary(results: List[ToolResult]) -> None:
        """Print one concise line per tool, CWE, and flavor after repeated runs."""
        groups: dict[
            tuple[str, str, str],
            dict[tuple[str, str], list[ToolResult]],
        ] = defaultdict(lambda: defaultdict(list))
        for result in results:
            group_key = (
                result.tool_name,
                result.test_case.cwe,
                result.test_case.flavor.value,
            )
            case_key = (
                str(result.test_case.path),
                result.test_case.stdin_data or "",
            )
            groups[group_key][case_key].append(result)

        header = (
            f"{'Tool':<12} | {'CWE':<8} | {'Flavor':<6} | {'Cases':>6} | "
            f"{'Detected':>10} | {'Unstable':>8} | {'Runs':>6} | "
            f"{'Errors':>6} | {'Mean case median (s)':>20}"
        )
        separator = "-" * len(header)
        print("\n" + separator)
        print("BENCHMARK SUMMARY (CASE-LEVEL DETECTION)")
        print(separator)
        print(header)
        print(separator)

        for (tool_name, cwe, flavor), cases in sorted(groups.items()):
            detected_cases = 0
            unstable_cases = 0
            valid_run_count = 0
            error_count = 0
            case_median_times = []
            classifiable_case_count = 0

            for case_results in cases.values():
                valid_results = [
                    result
                    for result in case_results
                    if result.outcome != DetectionOutcome.ERROR
                    and not result.metrics.timed_out
                ]
                error_count += len(case_results) - len(valid_results)
                valid_run_count += len(valid_results)
                if valid_results:
                    detections = sum(result.detected for result in valid_results)
                    detection_rate = detections / len(valid_results)
                    unstable_cases += 0 < detection_rate < 1
                    case_times = [
                        result.metrics.wall_clock_time_s for result in valid_results
                    ]
                    case_median_times.append(median(case_times))

                classification_runs = [
                    result
                    for result in valid_results
                    if result.repetition == 1
                ]
                if not classification_runs:
                    continue

                classifiable_case_count += 1
                detected_cases += classification_runs[0].detected

            mean_time = mean(case_median_times) if case_median_times else None
            mean_time_text = f"{mean_time:.5f}" if mean_time is not None else "N/A"
            print(
                f"{tool_name:<12} | {cwe:<8} | {flavor:<6} | "
                f"{classifiable_case_count:>6} | "
                f"{detected_cases:>5}/{classifiable_case_count:<4} | "
                f"{unstable_cases:>8} | {valid_run_count:>6} | "
                f"{error_count:>6} | {mean_time_text:>13}"
            )
        print(separator + "\n")

    @staticmethod
    def package_results(
        output_zip: Path,
        *,
        results_dir: Optional[Path] = None,
        csv_path: Optional[Path] = None,
        json_path: Optional[Path] = None,
        analysis_dir: Optional[Path] = None,
        include_raw_json: bool = True,
    ) -> tuple[Path, int, int]:
        """
        Packages benchmark result files (CSV, JSON) and analysis charts/summary
        into a compressed ZIP archive.

        Returns (resolved_zip_path, file_count, size_bytes).
        """
        resolved_zip = output_zip.resolve()
        if resolved_zip.suffix.lower() != ".zip":
            resolved_zip = resolved_zip.with_suffix(".zip")

        entries: list[tuple[Path, str]] = []
        seen_arcnames: set[str] = set()

        def add_file(file_path: Path, arcname: str) -> None:
            resolved_file = file_path.resolve()
            if not resolved_file.is_file():
                return
            if resolved_file == resolved_zip:
                return
            if resolved_file.name in IGNORED_ARCHIVE_NAMES:
                return
            if resolved_file.suffix.lower() == ".zip":
                return
            if arcname in seen_arcnames:
                return
            seen_arcnames.add(arcname)
            entries.append((resolved_file, arcname))

        explicit_mode = any(p is not None for p in (csv_path, json_path, analysis_dir))

        if explicit_mode:
            if csv_path is not None:
                if not csv_path.exists():
                    raise FileNotFoundError(f"CSV path not found: {csv_path}")
                if csv_path.is_file():
                    add_file(csv_path, f"csv/{csv_path.name}")
                else:
                    for item in sorted(csv_path.rglob("*")):
                        if item.is_file():
                            add_file(item, f"csv/{item.relative_to(csv_path).as_posix()}")

            if json_path is not None and include_raw_json:
                if not json_path.exists():
                    raise FileNotFoundError(f"JSON path not found: {json_path}")
                if json_path.is_file():
                    add_file(json_path, f"json/{json_path.name}")
                else:
                    for item in sorted(json_path.rglob("*")):
                        if item.is_file():
                            add_file(item, f"json/{item.relative_to(json_path).as_posix()}")

            if analysis_dir is not None:
                if not analysis_dir.is_dir():
                    raise FileNotFoundError(f"Analysis directory not found: {analysis_dir}")
                for item in sorted(analysis_dir.rglob("*")):
                    if item.is_file():
                        add_file(
                            item,
                            f"analysis/{item.relative_to(analysis_dir).as_posix()}",
                        )
        else:
            base_dir = (results_dir or Path("results")).resolve()
            if not base_dir.is_dir():
                raise FileNotFoundError(f"Results directory not found: {base_dir}")
            for item in sorted(base_dir.rglob("*")):
                if not item.is_file():
                    continue
                rel = item.relative_to(base_dir)
                if not include_raw_json and rel.parts and rel.parts[0] == "json":
                    continue
                add_file(item, rel.as_posix())

        if not entries:
            raise ValueError("No result files or charts found to package.")

        resolved_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(
            resolved_zip,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6,
        ) as archive:
            for src_file, arcname in entries:
                archive.write(src_file, arcname=arcname)

        size_bytes = resolved_zip.stat().st_size
        logger.info(
            "Packaged %d files into %s (%d bytes)",
            len(entries),
            resolved_zip,
            size_bytes,
        )
        return resolved_zip, len(entries), size_bytes
