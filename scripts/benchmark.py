"""100k-call benchmark reporting throughput, p50/p95/p99 latency, peak memory, specs, and worker speedup."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import sys
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from auditor.engine import evaluate_item
from auditor.ingest import iter_jsonl
from auditor.models import load_policy
from auditor.pipeline import run_pipeline
from generate_data import generate_dataset


def _get_peak_rss_mb() -> float | None:
    """Measure process peak RSS in MiB using stdlib only (Windows + Linux)."""
    if sys.platform == "win32":
        import ctypes.wintypes as wintypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            wintypes.DWORD,
        ]
        k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        if k32.K32GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
            return round(counters.PeakWorkingSetSize / (1024 * 1024), 2)
        return None
    try:
        import resource

        # Linux ru_maxrss is in KiB
        return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
    except Exception:
        return None


def _get_machine_specs() -> dict:
    total_ram_gb: float | None = None
    if sys.platform == "win32":
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            total_ram_gb = round(stat.ullTotalPhys / (1024 ** 3), 2)
    else:
        meminfo = Path("/proc/meminfo")
        if meminfo.exists():
            for line in meminfo.read_text(encoding="utf-8").splitlines():
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    total_ram_gb = round(kb / (1024 ** 2), 2)
                    break

    return {
        "os": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "total_ram_gb": total_ram_gb,
    }


def _measure_per_call_latency_ms(input_path: Path, policy_path: Path, limit: int = 5000) -> dict[str, float]:
    policy = load_policy(policy_path)
    latencies_ms: list[float] = []
    for idx, item in enumerate(iter_jsonl(input_path)):
        t0 = time.perf_counter()
        evaluate_item(item, policy)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        if idx + 1 >= limit:
            break
    latencies_ms.sort()
    n = len(latencies_ms)
    if n == 0:
        return {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    return {
        "sample_size": n,
        "p50_ms": round(latencies_ms[int(0.50 * (n - 1))], 4),
        "p95_ms": round(latencies_ms[int(0.95 * (n - 1))], 4),
        "p99_ms": round(latencies_ms[int(0.99 * (n - 1))], 4),
    }


def run_benchmark(
    count: int,
    seed: int,
    policy_path: Path,
    work_dir: Path,
    worker_counts: list[int],
    *,
    min_turns: int = 3,
    max_turns: int = 4,
) -> dict:
    work_dir.mkdir(parents=True, exist_ok=True)
    calls_file = work_dir / f"calls_{count}_{min_turns}_{max_turns}.jsonl"
    generate_dataset(calls_file, count=count, seed=seed, min_turns=min_turns, max_turns=max_turns)

    latency = _measure_per_call_latency_ms(calls_file, policy_path, limit=min(5000, count))

    runs: list[dict] = []
    baseline_sec: float | None = None
    for workers in worker_counts:
        db_file = work_dir / f"bench_w{workers}.db"
        if db_file.exists():
            db_file.unlink()

        t0 = time.perf_counter()
        accounting = run_pipeline(
            calls_file,
            policy_path,
            db_path=db_file,
            workers=workers,
            chunk_size=1000,
        )
        elapsed = time.perf_counter() - t0

        if baseline_sec is None:
            baseline_sec = elapsed
        speedup = baseline_sec / elapsed if elapsed > 0 else 0.0

        runs.append({
            "workers": workers,
            "elapsed_s": round(elapsed, 3),
            "throughput_calls_per_sec": round(accounting.total / elapsed, 1) if elapsed > 0 else 0.0,
            "speedup_vs_1_worker": round(speedup, 2),
            "process_peak_rss_mb": _get_peak_rss_mb(),
            "accounting": accounting.to_dict(),
        })

    # Measure Python heap peak separately on a 5k-call slice so tracemalloc does not distort timing
    tracemalloc_db = work_dir / "bench_tracemalloc.db"
    tracemalloc_db.unlink(missing_ok=True)
    slice_file = work_dir / "calls_tracemalloc_5k.jsonl"
    with calls_file.open("r", encoding="utf-8") as src_f, slice_file.open("w", encoding="utf-8") as dst_f:
        for i, line in enumerate(src_f):
            if i >= min(5000, count):
                break
            dst_f.write(line)
    tracemalloc.start()
    run_pipeline(slice_file, policy_path, db_path=tracemalloc_db, workers=1, chunk_size=1000)
    _, peak_heap_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "count": count,
        "seed": seed,
        "turns_range": f"{min_turns}-{max_turns}",
        "machine_specs": _get_machine_specs(),
        "per_call_latency_ms": latency,
        "streaming_peak_python_heap_5k_mb": round(peak_heap_bytes / (1024 * 1024), 2),
        "runs": runs,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark auditor on N synthetic calls.")
    parser.add_argument("--count", type=int, default=100000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--min-turns", type=int, default=3)
    parser.add_argument("--max-turns", type=int, default=4)
    parser.add_argument("--policy", type=Path, default=Path("config/policy.yaml"))
    parser.add_argument("--work-dir", type=Path, default=Path("data/bench"))
    parser.add_argument("--workers", type=str, default="1,2,4")
    args = parser.parse_args()

    worker_list = [int(w.strip()) for w in args.workers.split(",") if w.strip()]
    report = run_benchmark(
        args.count,
        args.seed,
        args.policy,
        args.work_dir,
        worker_list,
        min_turns=args.min_turns,
        max_turns=args.max_turns,
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
