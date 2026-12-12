#!/bin/bash
# Build everything, then run workloads through run.sh, writing the observer
# output to a folder other than results/.
#
# Usage: ./run_to.sh <out-dir> [<workload> <ipc> [role]]
#   out-dir:  where the JSON files go (created if missing; relative paths
#             are taken from the current directory)
#   workload, ipc, role: as for run.sh. Without them, every workload/ipc
#             combination is run for the consumer and the producer.
#
# Examples:
#   ./run_to.sh results-bonus                      # all 18 runs
#   ./run_to.sh results-bonus market-data unix both

set -euo pipefail

usage() {
	echo "Usage: $0 <out-dir> [<market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer|both]]" >&2
	exit 1
}

[ $# -ge 1 ] || usage

out_dir=$1
shift
case $out_dir in "" | -*) usage ;; esac
[ $# -eq 0 ] || [ $# -ge 2 ] || usage

mkdir -p "$out_dir"
out_dir=$(cd "$out_dir" && pwd)

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"

echo "Building..."
bazel build //...

export RESULTS_DIR=$out_dir

if [ $# -ge 2 ]; then
	./run.sh "$@"
	exit
fi

for w in market-data cpu-intensive io-intensive; do
	for i in shm unix net; do
		for r in consumer producer; do
			echo "=== $w $i $r ==="
			./run.sh "$w" "$i" "$r"
		done
	done
done

echo "All results in $out_dir"
