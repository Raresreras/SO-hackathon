#!/usr/bin/env python3
import argparse
import glob
import json
import os
import subprocess
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS_DIR = os.path.join(ROOT_DIR, "results")
PLOTS_DIR = os.path.join(RESULTS_DIR, "plots")
BUCKETS = ["<10us", "<100us", "<1ms", "<10ms", ">=10ms"]

WORKLOADS = ["market-data", "cpu-intensive", "io-intensive"]
IPCS = ["shm", "unix", "net"]
ROLES = ["consumer"]  # Change to ["consumer", "producer"] to observe both


def run_all_workloads():
    run_sh = os.path.join(ROOT_DIR, "run.sh")
    for workload in WORKLOADS:
        for ipc in IPCS:
            for role in ROLES:
                # Cache/refresh sudo credentials so the background observer never stalls.
                if os.geteuid() != 0:
                    subprocess.run(["sudo", "-v"], check=True)

                print(f"=== Running {workload} / {ipc} ({role}) ===")
                res = subprocess.run(
                    ["bash", run_sh, workload, ipc, role],
                    cwd=ROOT_DIR,
                )
                if res.returncode != 0:
                    print(
                        f"Warning: {workload}/{ipc}/{role} failed (exit {res.returncode})",
                        file=sys.stderr,
                    )


def load_ndjson(path):
    samples = []
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            sample = json.loads(line)
            # thread_start / thread_exit lines are events, not per-second samples.
            if "event" in sample:
                continue
            samples.append(sample)
    return samples


def plot_single_run(name, samples):
    t0 = samples[0]["timestamp"]
    times = [s["timestamp"] - t0 for s in samples]
    counts = [s["syscall_count"] for s in samples]
    errors = [s["syscall_errors"] for s in samples]

    total_hist = [0] * len(BUCKETS)
    for s in samples:
        for i, v in enumerate(s["syscall_duration_histogram"]):
            total_hist[i] += v

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.5))
    fig.suptitle(name)

    # Panel 1: Metrics over time
    ax1.plot(times, counts, marker="o", label="syscall_count")
    ax1.plot(times, errors, marker="x", label="syscall_errors")
    ax1.set_xlabel("Elapsed time (s)")
    ax1.set_ylabel("Count / sec")
    ax1.set_title("Syscalls & Errors Over Time")
    ax1.legend()
    ax1.grid(True, alpha=0.3)

    # Panel 2: Duration histogram
    ax2.bar(BUCKETS, total_hist, color="steelblue")
    ax2.set_xlabel("Duration bucket")
    ax2.set_ylabel("Total syscalls")
    ax2.set_title("Syscall Duration Histogram")
    ax2.grid(True, axis="y", alpha=0.3)

    plt.tight_layout()
    out_path = os.path.join(PLOTS_DIR, f"{name}.png")
    plt.savefig(out_path, dpi=150)
    plt.close(fig)
    print(f"Saved {out_path}")


def plot_all():
    os.makedirs(PLOTS_DIR, exist_ok=True)
    files = sorted(glob.glob(os.path.join(RESULTS_DIR, "*.json")))
    if not files:
        print(f"No JSON files found in {RESULTS_DIR}/")
        return

    summary = {}
    for path in files:
        name = os.path.splitext(os.path.basename(path))[0]
        role = name.rsplit("-", 1)[-1]
        if role not in ROLES:
            continue

        samples = load_ndjson(path)
        if not samples:
            print(f"Skipping empty file: {path}")
            continue
        plot_single_run(name, samples)
        summary[name] = sum(s["syscall_count"] for s in samples)

    if len(summary) > 1:
        fig, ax = plt.subplots(figsize=(10, 5))
        bars = ax.bar(summary.keys(), summary.values(), color="teal")
        ax.set_ylabel("Total syscalls")
        ax.set_title("Total Syscalls Comparison Across Runs")

        max_val = max(summary.values())
        if max_val > 0:
            ax.set_ylim(0, max_val * 1.05)

        ax.bar_label(bars, padding=3, fontsize=8)
        plt.setp(
            ax.get_xticklabels(),
            rotation=30,
            ha="right",
            rotation_mode="anchor",
        )
        ax.grid(True, axis="y", alpha=0.3)
        plt.tight_layout()
        out_path = os.path.join(PLOTS_DIR, "comparison.png")
        plt.savefig(out_path, dpi=150)
        plt.close(fig)
        print(f"Saved {out_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Run all observer workloads and plot results/*.json."
    )
    parser.add_argument(
        "--plot-only",
        action="store_true",
        help="Skip running workloads and only plot existing results/*.json files.",
    )
    args = parser.parse_args()

    if not args.plot_only:
        run_all_workloads()
    plot_all()


if __name__ == "__main__":
    main()
