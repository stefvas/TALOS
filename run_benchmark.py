#!/usr/bin/env python3
"""
TALOS Migration Protocol Benchmark Runner
==========================================
Benchmarks Redis, SQLite, and llama.cpp workloads across varying state sizes
up to 16GB. Outputs per-phase timing tables and CSV data for plotting.
"""
import os
import sys
import gc
import mmap
import json
import time
import statistics
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from talos.crypto import (generate_keypair, serialize_public_key,
                          sign_data, verify_signature, sha256)
from talos.protocol import (run_migration, run_migration_large,
                            EnrollmentState, _LARGE_STATE_THRESHOLD,
                            cleanup_stale_llama)
from talos.workloads import RedisWorkload, SQLiteWorkload, LlamaCppWorkload

RESULTS_DIR = Path(__file__).parent / "results"


def create_enrollment():
    """Create one-time enrollment state (Orchestrator + SMN + TMN keys)."""
    orch_priv, orch_pub = generate_keypair()
    smn_priv, smn_pub = generate_keypair()
    tmn_priv, tmn_pub = generate_keypair()

    smn_pub_bytes = serialize_public_key(smn_pub)
    tmn_pub_bytes = serialize_public_key(tmn_pub)

    smn_cert = sign_data(orch_priv, smn_pub_bytes + b"SMN")
    tmn_cert = sign_data(orch_priv, tmn_pub_bytes + b"TMN")

    return EnrollmentState(
        orchestrator_pub=orch_pub,
        smn_private=smn_priv, smn_public=smn_pub, smn_cert=smn_cert,
        tmn_private=tmn_priv, tmn_public=tmn_pub, tmn_cert=tmn_cert)


def generate_synthetic_state(target_bytes):
    """Generate non-compressible synthetic state data in chunks."""
    chunk_size = min(64 * 1024 * 1024, target_bytes)  # 64MB max chunk
    parts = []
    remaining = target_bytes
    while remaining > 0:
        sz = min(chunk_size, remaining)
        parts.append(os.urandom(sz))
        remaining -= sz
    return b"".join(parts)


# Maximum practical fill size for Redis/SQLite before synthetic padding
_MAX_REAL_FILL = 100 * 1024 * 1024  # 100MB


def _prepare_state(workload_name, workload, size_bytes):
    """Prepare state data for the given workload and target size.

    For Redis/SQLite at sizes > 100MB, fills at 100MB then pads the
    extracted state with random bytes to reach the target. This avoids
    spending hours inserting millions of keys.

    For sizes > 4GB, writes to a temp file and returns an mmap object
    to avoid requiring contiguous physical memory.
    """
    if workload_name == "Redis":
        fill_target = min(size_bytes, _MAX_REAL_FILL)
        workload.start()
        n = workload.fill_data(fill_target)
        real_state = workload.extract_state()
        workload.stop()
    elif workload_name == "LlamaCpp":
        # LlamaCpp handles its own large state padding
        if size_bytes > 4 * 1024**3:
            return _prepare_state_mmap(workload, size_bytes)
        n = workload.fill_data(size_bytes)
        return n, workload.extract_state()
    else:
        # SQLite
        fill_target = min(size_bytes, _MAX_REAL_FILL)
        n = workload.fill_data(fill_target)
        real_state = workload.extract_state()

    # Pad with synthetic data if the real state is smaller than target
    if len(real_state) >= size_bytes:
        return n, real_state

    if size_bytes > 4 * 1024**3:
        # Use mmap-backed file for very large states
        return _pad_to_mmap(n, real_state, size_bytes)

    # In-memory padding for moderate sizes
    pad_needed = size_bytes - len(real_state)
    chunk = 64 * 1024 * 1024
    parts = [real_state]
    while pad_needed > 0:
        sz = min(chunk, pad_needed)
        parts.append(os.urandom(sz))
        pad_needed -= sz
    state_data = b"".join(parts)
    del parts
    gc.collect()
    return n, state_data


def _prepare_state_mmap(workload, size_bytes):
    """Prepare llama.cpp state via mmap for sizes > 4GB."""
    model_path = workload.model_path
    model_size = os.path.getsize(model_path)
    tmp = Path("/tmp/talos_state_large.bin")
    chunk = 64 * 1024 * 1024
    with open(tmp, "wb") as f:
        # Write model bytes in chunks
        with open(model_path, "rb") as mf:
            while True:
                blk = mf.read(chunk)
                if not blk:
                    break
                f.write(blk)
        # Pad with random data
        remaining = size_bytes - model_size
        while remaining > 0:
            sz = min(chunk, remaining)
            f.write(os.urandom(sz))
            remaining -= sz
    fd = os.open(str(tmp), os.O_RDONLY)
    mm = mmap.mmap(fd, size_bytes, access=mmap.ACCESS_READ)
    os.close(fd)
    return size_bytes, mm


def _pad_to_mmap(n, real_state, size_bytes):
    """Write real_state + random padding to a temp file and return mmap."""
    tmp = Path("/tmp/talos_state_large.bin")
    chunk = 64 * 1024 * 1024
    with open(tmp, "wb") as f:
        f.write(real_state)
        remaining = size_bytes - len(real_state)
        while remaining > 0:
            sz = min(chunk, remaining)
            f.write(os.urandom(sz))
            remaining -= sz
    del real_state
    gc.collect()
    fd = os.open(str(tmp), os.O_RDONLY)
    mm = mmap.mmap(fd, size_bytes, access=mmap.ACCESS_READ)
    os.close(fd)
    return n, mm


def run_workload_benchmark(workload_name, workload, enrollment,
                           state_sizes, iterations, tracer_path,
                           gramine_tracer=False):
    """Run benchmark for one workload across all state sizes."""
    binary_path = workload.get_binary_path()
    results = {}

    for size_label, size_bytes in state_sizes:
        # Reduce iterations for very large states
        effective_iters = iterations
        if size_bytes >= 4 * 1024**3:       # >= 4GB
            effective_iters = min(iterations, 3)
        elif size_bytes >= 1 * 1024**3:     # >= 1GB
            effective_iters = min(iterations, 5)
        elif size_bytes >= 100 * 1024**2:   # >= 100MB
            effective_iters = min(iterations, 10)
        elif size_bytes >= 10 * 1024**2:    # >= 10MB
            effective_iters = min(iterations, 50)

        print(f"\n  [{workload_name}] State size: {size_label} "
              f"({effective_iters} iterations)")

        n, state_data = _prepare_state(workload_name, workload, size_bytes)

        actual_size = len(state_data)
        print(f"    Actual state: {actual_size} bytes "
              f"({actual_size / (1024**2):.2f} MB)")

        launch_args = workload.get_launch_args()
        all_timings_full = []
        all_timings_nopox = []
        use_large = actual_size > _LARGE_STATE_THRESHOLD

        migrate_fn = run_migration_large if use_large else run_migration

        for i in range(effective_iters):
            # Kill stale llama-cli processes before each iteration
            if workload_name == "LlamaCpp":
                cleanup_stale_llama()

            # Full TALOS protocol
            timings, sc_info, intro_info, ok = migrate_fn(
                enrollment, state_data, binary_path, launch_args,
                max_trace_syscalls=300, run_pox=True,
                tracer_path=tracer_path, gramine_tracer=gramine_tracer)
            all_timings_full.append(timings)

            # Ablation: TALOS minus PoX
            timings_np, _, _, ok_np = migrate_fn(
                enrollment, state_data, binary_path, launch_args,
                max_trace_syscalls=300, run_pox=False,
                tracer_path=tracer_path, gramine_tracer=gramine_tracer)
            all_timings_nopox.append(timings_np)

            if (i + 1) % max(1, effective_iters // 5) == 0:
                print(f"    Progress: {i+1}/{effective_iters}")

            gc.collect()

        results[size_label] = {
            "actual_bytes": actual_size,
            "items": n,
            "full": aggregate_timings(all_timings_full),
            "nopox": aggregate_timings(all_timings_nopox),
            "sc_cfg": sc_info,
            "introspection": intro_info,
        }

        # Free state data for large sizes before next iteration
        if use_large:
            del state_data
            gc.collect()

        # Cleanup workload state
        if hasattr(workload, '_state_data'):
            workload._state_data = None
            gc.collect()

    return results


def aggregate_timings(timing_list):
    """Compute min/max/mean/std for each timing phase."""
    if not timing_list:
        return {}
    keys = timing_list[0].keys()
    agg = {}
    for k in keys:
        vals = [t[k] for t in timing_list if k in t]
        if vals:
            agg[k] = {
                "min": min(vals),
                "max": max(vals),
                "mean": statistics.mean(vals),
                "std": statistics.stdev(vals) if len(vals) > 1 else 0.0,
            }
    return agg


PHASE_DISPLAY = [
    ("Migration Affinity Phase", [
        ("verify_tmn",        "  Verify TMN"),
        ("extract_app_state", "  Extract App. State"),
        ("mask_state",        "  Mask State"),
    ]),
    ("Verifiable Import Phase", [
        ("verify_smn",    "  Verify SMN"),
        ("unmask_state",  "  UnMask State"),
        ("dump_app_state","  Dump App State"),
        ("sc_cfi",        "  SC-CFI"),
        ("elf_conf",      "  ELF Conf"),
    ]),
    ("Verification Phase", [
        ("verification", "  Digest Comparison"),
    ]),
]


def print_timing_table(label, agg):
    """Print a nicely formatted timing table matching paper Table 3."""
    hdr = f"{'Phase':<30s} {'Min(ms)':>9s} {'Max(ms)':>9s} " \
          f"{'Mean(ms)':>9s} {'Std(ms)':>9s}"
    sep = "-" * len(hdr)
    print(f"\n=== {label} ===")
    print(hdr)
    print(sep)
    for phase_name, steps in PHASE_DISPLAY:
        phase_total = {"min": 0, "max": 0, "mean": 0, "std": 0}
        for key, display in steps:
            if key in agg:
                v = agg[key]
                print(f"{display:<30s} {v['min']:9.3f} {v['max']:9.3f} "
                      f"{v['mean']:9.3f} {v['std']:9.3f}")
                phase_total["mean"] += v["mean"]
        print(f"  {'[subtotal]':<28s} {'':>9s} {'':>9s} "
              f"{phase_total['mean']:9.3f}")
    print(sep)
    if "total" in agg:
        t = agg["total"]
        print(f"{'TOTAL':<30s} {t['min']:9.3f} {t['max']:9.3f} "
              f"{t['mean']:9.3f} {t['std']:9.3f}")


def write_csv(results, workload_name, out_dir):
    """Write CSV files for later plotting."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # Per-phase timing CSV
    csv = out_dir / f"{workload_name.lower()}_phases.csv"
    with open(csv, "w") as f:
        f.write("state_size,phase,min_ms,max_ms,mean_ms,std_ms\n")
        for size_label, data in results.items():
            for agg_type in ["full", "nopox"]:
                agg = data[agg_type]
                tag = "" if agg_type == "full" else "_nopox"
                for phase_name, steps in PHASE_DISPLAY:
                    for key, display in steps:
                        if key in agg:
                            v = agg[key]
                            f.write(f"{size_label},{key}{tag},"
                                    f"{v['min']:.4f},{v['max']:.4f},"
                                    f"{v['mean']:.4f},{v['std']:.4f}\n")
                if "total" in agg:
                    v = agg["total"]
                    f.write(f"{size_label},total{tag},"
                            f"{v['min']:.4f},{v['max']:.4f},"
                            f"{v['mean']:.4f},{v['std']:.4f}\n")
    print(f"  CSV written: {csv}")

    # Scalability CSV (total vs state size)
    csv2 = out_dir / f"{workload_name.lower()}_scalability.csv"
    with open(csv2, "w") as f:
        f.write("state_size,actual_bytes,total_mean_ms,total_std_ms,"
                "nopox_mean_ms,nopox_std_ms\n")
        for size_label, data in results.items():
            ab = data["actual_bytes"]
            fm = data["full"].get("total", {}).get("mean", 0)
            fs = data["full"].get("total", {}).get("std", 0)
            nm = data["nopox"].get("total", {}).get("mean", 0)
            ns = data["nopox"].get("total", {}).get("std", 0)
            f.write(f"{size_label},{ab},{fm:.4f},{fs:.4f},"
                    f"{nm:.4f},{ns:.4f}\n")
    print(f"  CSV written: {csv2}")


def print_workload_characterization(workload_name, results):
    """Print workload characterization table."""
    first_key = list(results.keys())[0]
    sc = results[first_key].get("sc_cfg", {})
    intro = results[first_key].get("introspection", {})
    print(f"\n=== Workload Characterization: {workload_name} ===")
    print(f"  SC-CFG syscalls:  {sc.get('syscall_count', 'N/A')}")
    print(f"  SC-CFG edges:     {sc.get('edge_count', 'N/A')}")
    print(f"  ELF sections:     {intro.get('section_count', 'N/A')}")
    print(f"  ELF symbols:      {intro.get('symbol_count', 'N/A')}")


def save_incremental(all_results):
    """Save results after each workload completes."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / "benchmark_results.json"
    def make_serializable(obj):
        if isinstance(obj, dict):
            return {k: make_serializable(v) for k, v in obj.items()}
        if isinstance(obj, (set, frozenset)):
            return list(obj)
        if isinstance(obj, bytes):
            return obj.hex()
        return obj
    with open(json_path, "w") as f:
        import json as _json
        _json.dump(make_serializable(all_results), f, indent=2, default=str)
    print(f"  [Checkpoint] Results saved to {json_path}")


def main():
    parser = argparse.ArgumentParser(description="TALOS migration benchmark")
    parser.add_argument("-n", "--iterations", type=int, default=100,
                        help="Iterations per scenario (default: 100)")
    parser.add_argument("--sizes", nargs="+",
                        default=["1K", "10K", "100K", "1M", "10M",
                                 "100M", "1G", "4G", "8G", "16G"],
                        help="State sizes to benchmark")
    parser.add_argument("--workloads", nargs="+",
                        default=["redis", "sqlite", "llama"],
                        help="Workloads: redis, sqlite, llama")
    parser.add_argument("--gramine", action="store_true",
                        help="Use Gramine-native tracer instead of ptrace")
    parser.add_argument("--redis-port", type=int, default=16379)
    parser.add_argument("--llama-model", type=str,
                        default=LlamaCppWorkload.DEFAULT_MODEL)
    args = parser.parse_args()

    size_map = {
        "1K":   ("1KB",  1024),
        "10K":  ("10KB", 10 * 1024),
        "100K": ("100KB", 100 * 1024),
        "1M":   ("1MB",  1024 * 1024),
        "10M":  ("10MB", 10 * 1024**2),
        "100M": ("100MB", 100 * 1024**2),
        "1G":   ("1GB",  1 * 1024**3),
        "4G":   ("4GB",  4 * 1024**3),
        "8G":   ("8GB",  8 * 1024**3),
        "16G":  ("16GB", 16 * 1024**3),
    }
    state_sizes = [(size_map[s][0], size_map[s][1])
                   for s in args.sizes if s in size_map]

    if args.gramine:
        tracer_path = str(Path(__file__).parent / "gramine" / "gramine_tracer.py")
        if not os.path.exists(tracer_path):
            print(f"ERROR: gramine_tracer.py not found at {tracer_path}")
            sys.exit(1)
        print(f"Tracer: Gramine-native ({tracer_path})")
    else:
        tracer_path = str(Path(__file__).parent / "tracer")
        if not os.path.exists(tracer_path):
            print(f"ERROR: tracer binary not found at {tracer_path}")
            print("Compile with: gcc -O2 -o benchmark/tracer benchmark/tracer.c")
            sys.exit(1)

    print("=" * 60)
    print("TALOS Migration Protocol Benchmark")
    print("=" * 60)
    print(f"Iterations (max): {args.iterations}")
    print(f"State sizes: {[s[0] for s in state_sizes]}")
    print(f"Workloads: {args.workloads}")
    if not args.gramine:
        print(f"Tracer: {tracer_path}")

    enrollment = create_enrollment()
    print("Enrollment keys generated.")

    all_results = {}

    if "redis" in args.workloads:
        print("\n" + "-" * 60)
        print("Workload: Redis")
        print("-" * 60)
        workload = RedisWorkload(port=args.redis_port)
        results = run_workload_benchmark(
            "Redis", workload, enrollment,
            state_sizes, args.iterations, tracer_path,
            gramine_tracer=args.gramine)
        all_results["Redis"] = results

        for sz in results:
            print_timing_table(f"Redis - {sz} (TALOS Full)", results[sz]["full"])
            print_timing_table(f"Redis - {sz} (TALOS-PoX)", results[sz]["nopox"])

        print_workload_characterization("Redis", results)
        write_csv(results, "Redis", RESULTS_DIR)
        save_incremental(all_results)

    if "sqlite" in args.workloads:
        print("\n" + "-" * 60)
        print("Workload: SQLite")
        print("-" * 60)
        workload = SQLiteWorkload()
        results = run_workload_benchmark(
            "SQLite", workload, enrollment,
            state_sizes, args.iterations, tracer_path,
            gramine_tracer=args.gramine)
        all_results["SQLite"] = results

        for sz in results:
            print_timing_table(f"SQLite - {sz} (TALOS Full)", results[sz]["full"])
            print_timing_table(f"SQLite - {sz} (TALOS-PoX)", results[sz]["nopox"])

        print_workload_characterization("SQLite", results)
        write_csv(results, "SQLite", RESULTS_DIR)
        save_incremental(all_results)

    if "llama" in args.workloads:
        print("\n" + "-" * 60)
        print("Workload: LlamaCpp (TinyLlama 1.1B)")
        print("-" * 60)
        workload = LlamaCppWorkload(model_path=args.llama_model)
        results = run_workload_benchmark(
            "LlamaCpp", workload, enrollment,
            state_sizes, args.iterations, tracer_path,
            gramine_tracer=args.gramine)
        all_results["LlamaCpp"] = results

        for sz in results:
            print_timing_table(f"LlamaCpp - {sz} (TALOS Full)",
                               results[sz]["full"])
            print_timing_table(f"LlamaCpp - {sz} (TALOS-PoX)",
                               results[sz]["nopox"])

        print_workload_characterization("LlamaCpp", results)
        write_csv(results, "LlamaCpp", RESULTS_DIR)
        save_incremental(all_results)

    # Final save
    save_incremental(all_results)
    print("\nAll results saved.")

    # Print ablation summary
    print("\n" + "=" * 60)
    print("ABLATION SUMMARY: TALOS Full vs TALOS-PoX")
    print("=" * 60)
    for wl_name, res in all_results.items():
        print(f"\n  {wl_name}:")
        print(f"  {'Size':<8s} {'Full(ms)':>12s} {'-PoX(ms)':>12s} "
              f"{'D(ms)':>12s} {'PoX %':>8s}")
        for sz, data in res.items():
            fm = data["full"].get("total", {}).get("mean", 0)
            nm = data["nopox"].get("total", {}).get("mean", 0)
            delta = fm - nm
            pct = (delta / fm * 100) if fm > 0 else 0
            print(f"  {sz:<8s} {fm:12.3f} {nm:12.3f} "
                  f"{delta:12.3f} {pct:7.1f}%")


if __name__ == "__main__":
    main()
