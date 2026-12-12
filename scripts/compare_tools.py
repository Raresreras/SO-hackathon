#!/usr/bin/env python3
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(ROOT_DIR, "bazel-bin")
PLOTS_DIR = os.path.join(ROOT_DIR, "results", "plots")

WORKLOAD_PREFIX = {
    "market-data": "md",
    "cpu-intensive": "cpuint",
    "io-intensive": "io",
}
IPC_DIR = {
    "shm": "shm",
    "unix": "unix-sock",
    "net": "net-sock",
}


def start_producer(prod_bin, workdir):
    proc = subprocess.Popen(
        [prod_bin],
        cwd=workdir,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)
    return proc


def stop_proc(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run_baseline(prod_bin, cons_bin, workdir):
    prod = start_producer(prod_bin, workdir)
    try:
        t0 = time.perf_counter()
        subprocess.run(
            [cons_bin],
            cwd=workdir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        elapsed = time.perf_counter() - t0
    finally:
        stop_proc(prod)
    return {"tool": "baseline", "time_s": elapsed, "syscalls": None, "errors": None}


def run_observer(prod_bin, cons_bin, workdir):
    obs_bin = os.path.join(BIN_DIR, "observer", "observer")
    tmp = tempfile.NamedTemporaryFile(prefix="obs_", suffix=".json", delete=False)
    tmp.close()

    prod = start_producer(prod_bin, workdir)
    obs = None
    try:
        t0 = time.perf_counter()
        cons = subprocess.Popen(
            [cons_bin],
            cwd=workdir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(tmp.name, "w") as out_f:
            obs = subprocess.Popen(
                ["sudo", obs_bin, str(cons.pid)],
                stdout=out_f,
                stderr=subprocess.DEVNULL,
            )
        cons.wait()
        elapsed = time.perf_counter() - t0
        time.sleep(1.5)  # let observer emit final sample
    finally:
        if obs and obs.poll() is None:
            subprocess.run(["sudo", "kill", "-INT", str(obs.pid)], stderr=subprocess.DEVNULL)
            obs.wait()
        stop_proc(prod)

    syscalls, errors = 0, 0
    with open(tmp.name, "r") as f:
        for line in f:
            line = line.strip()
            if line:
                sample = json.loads(line)
                if "event" in sample:  # thread_start / thread_exit
                    continue
                syscalls += sample.get("syscall_count", 0)
                errors += sample.get("syscall_errors", 0)
    os.unlink(tmp.name)

    return {"tool": "observer (eBPF)", "time_s": elapsed, "syscalls": syscalls, "errors": errors}


def run_strace(prod_bin, cons_bin, workdir):
    if not shutil.which("strace"):
        print("Skipping strace (not installed)", file=sys.stderr)
        return None

    prod = start_producer(prod_bin, workdir)
    try:
        t0 = time.perf_counter()
        res = subprocess.run(
            ["strace", "-c", cons_bin],
            cwd=workdir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        elapsed = time.perf_counter() - t0
    finally:
        stop_proc(prod)

    syscalls, errors = None, 0
    for line in res.stderr.splitlines():
        if line.strip().endswith("total"):
            parts = line.split()
            # Columns: %time, seconds, usecs/call, calls, [errors], total
            syscalls = int(parts[3])
            if len(parts) >= 6:
                errors = int(parts[4])
            break

    return {"tool": "strace -c", "time_s": elapsed, "syscalls": syscalls, "errors": errors}


def run_perf_trace(prod_bin, cons_bin, workdir):
    if not shutil.which("perf"):
        print("Skipping perf trace (not installed)", file=sys.stderr)
        return None

    prod = start_producer(prod_bin, workdir)
    try:
        t0 = time.perf_counter()
        res = subprocess.run(
            ["sudo", "perf", "trace", "-s", cons_bin],
            cwd=workdir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        elapsed = time.perf_counter() - t0
    finally:
        stop_proc(prod)

    syscalls, errors = 0, 0
    row_re = re.compile(r"^\s*[a-zA-Z0-9_]+\s+(\d+)\s+(\d+)\s+[\d.]+")
    for line in res.stderr.splitlines():
        m = row_re.match(line)
        if m:
            syscalls += int(m.group(1))
            errors += int(m.group(2))

    return {"tool": "perf trace -s", "time_s": elapsed, "syscalls": syscalls, "errors": errors}


def run_bpftrace(prod_bin, cons_bin, workdir):
    if not shutil.which("bpftrace"):
        print("Skipping bpftrace (not installed)", file=sys.stderr)
        return None

    script = (
        "tracepoint:raw_syscalls:sys_enter /pid == $1/ { @start[tid] = nsecs; } "
        "tracepoint:raw_syscalls:sys_exit /pid == $1 && @start[tid]/ { "
        "@calls = count(); if (args->ret < 0) { @errors = count(); } delete(@start[tid]); }"
    )

    prod = start_producer(prod_bin, workdir)
    bpf = None
    try:
        t0 = time.perf_counter()
        cons = subprocess.Popen(
            [cons_bin],
            cwd=workdir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        bpf = subprocess.Popen(
            ["sudo", "bpftrace", "-e", script, str(cons.pid)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        cons.wait()
        elapsed = time.perf_counter() - t0
        time.sleep(0.5)
    finally:
        if bpf and bpf.poll() is None:
            subprocess.run(["sudo", "kill", "-INT", str(bpf.pid)], stderr=subprocess.DEVNULL)
        out = bpf.communicate()[0] if bpf else ""
        stop_proc(prod)

    syscalls, errors = 0, 0
    for line in out.splitlines():
        if line.startswith("@calls:"):
            syscalls = int(line.split(":")[1].strip())
        elif line.startswith("@errors:"):
            errors = int(line.split(":")[1].strip())

    return {"tool": "bpftrace", "time_s": elapsed, "syscalls": syscalls, "errors": errors}


def plot_comparison(results, workload, ipc):
    os.makedirs(PLOTS_DIR, exist_ok=True)
    tools = [r["tool"] for r in results]
    times = [r["time_s"] for r in results]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
    fig.suptitle(f"Tool Comparison ({workload} / {ipc})")

    # Panel 1: Runtime Overhead
    bars1 = ax1.bar(tools, times, color="steelblue")
    ax1.set_ylabel("Wall-clock time (s)")
    ax1.set_title("Runtime Overhead")
    if times and max(times) > 0:
        ax1.set_ylim(0, max(times) * 1.12)
    ax1.bar_label(bars1, fmt="%.2fs", padding=3, fontsize=8)
    plt.setp(ax1.get_xticklabels(), rotation=25, ha="right", rotation_mode="anchor")
    ax1.grid(True, axis="y", alpha=0.3)

    # Panel 2: Syscall Count Accuracy
    counted = [r for r in results if r["syscalls"] is not None]
    counts = [r["syscalls"] for r in counted]
    bars2 = ax2.bar([r["tool"] for r in counted], counts, color="teal")
    ax2.set_ylabel("Total syscalls recorded")
    ax2.set_title("Syscall Count Accuracy")
    if counts and max(counts) > 0:
        ax2.set_ylim(0, max(counts) * 1.12)
    ax2.bar_label(bars2, padding=3, fontsize=8)
    plt.setp(ax2.get_xticklabels(), rotation=25, ha="right", rotation_mode="anchor")
    ax2.grid(True, axis="y", alpha=0.3)

    plt.tight_layout()
    out_path = os.path.join(PLOTS_DIR, "tool_comparison.png")
    plt.savefig(out_path, dpi=150)
    plt.close(fig)
    print(f"\nSaved chart to {out_path}")


def main():
    parser = argparse.ArgumentParser(description="Benchmark observer vs strace, perf trace, and bpftrace.")
    parser.add_argument("--workload", default="io-intensive", choices=WORKLOAD_PREFIX.keys())
    parser.add_argument("--ipc", default="unix", choices=IPC_DIR.keys())
    args = parser.parse_args()

    if os.geteuid() != 0:
        subprocess.run(["sudo", "-v"], check=True)

    prefix = WORKLOAD_PREFIX[args.workload]
    workdir = os.path.join(ROOT_DIR, args.workload, IPC_DIR[args.ipc])
    prod_bin = os.path.join(BIN_DIR, args.workload, f"{prefix}-{args.ipc}-producer")
    cons_bin = os.path.join(BIN_DIR, args.workload, f"{prefix}-{args.ipc}-consumer")

    runners = [
        ("baseline", run_baseline),
        ("observer", run_observer),
        ("strace -c", run_strace),
        ("perf trace -s", run_perf_trace),
        ("bpftrace", run_bpftrace),
    ]

    results = []
    for label, fn in runners:
        print(f"=== Running {label} on {args.workload}/{args.ipc} ===")
        r = fn(prod_bin, cons_bin, workdir)
        if r:
            results.append(r)

    base_time = results[0]["time_s"]
    print("\n### Benchmark Results (Markdown for REPORT.md)\n")
    print("| Tool | Wall-Clock Time (s) | Overhead vs Baseline | Total Syscalls | Errors |")
    print("| :--- | :---: | :---: | :---: | :---: |")
    for r in results:
        overhead = ((r["time_s"] - base_time) / base_time) * 100.0
        overhead_str = "—" if r["tool"] == "baseline" else f"{overhead:+.1f}%"
        sc = "—" if r["syscalls"] is None else str(r["syscalls"])
        er = "—" if r["errors"] is None else str(r["errors"])
        print(f"| `{r['tool']}` | {r['time_s']:.3f} | {overhead_str} | {sc} | {er} |")

    plot_comparison(results, args.workload, args.ipc)


if __name__ == "__main__":
    main()
