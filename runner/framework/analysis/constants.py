OUTCOMES = ("TP", "FP", "TN", "FN")
BOOTSTRAP_ITERATIONS = 2_000
BOOTSTRAP_SEED = 42
BASELINE_TOOLS = frozenset({"native"})
STATIC_ANALYSIS_TOOLS = frozenset({"clang-tidy", "cppcheck"})
PERFORMANCE_METRICS = {
    "wall_clock_time_s": "Wall-clock time (s)",
    "user_time_s": "User CPU time (s)",
    "sys_time_s": "System CPU time (s)",
    "peak_rss_kb": "Peak RSS (KB)",
}
