#!/bin/bash
# Usage: ./run.sh <workload> <ipc> [role]
#   workload: market-data | cpu-intensive | io-intensive
#   ipc:      shm | unix | net
#   role:     consumer (default) | producer | both
#             (both: one observer watches producer and consumer together,
#             each JSON line carries "pid" and "role")
# Output:     results/<workload>-<ipc>-<role>.json (one JSON object per line)
#             Set RESULTS_DIR to write somewhere else (relative to the repo root
#             or absolute).

set -euo pipefail

usage() {
	echo "Usage: $0 <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer|both]" >&2
	exit 1
}

[ $# -ge 2 ] || usage
workload=$1
ipc=$2
role=${3:-consumer}

case $workload in
market-data) prefix=md ;;
cpu-intensive) prefix=cpuint ;;
io-intensive) prefix=io ;;
*) usage ;;
esac

case $ipc in
shm) dir=shm ;;
unix) dir=unix-sock ;;
net) dir=net-sock ;;
*) usage ;;
esac

case $role in
consumer | producer | both) ;;
*) usage ;;
esac

sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=
# Ask for the password now: the observer runs in the background, where sudo
# cannot prompt for it.
[ -z "$sudo" ] || sudo -v

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
bazel build //... >/dev/null

bin=$root/bazel-bin
results=${RESULTS_DIR:-results}
case $results in /*) ;; *) results=$root/$results ;; esac
mkdir -p "$results"
out=$results/$workload-$ipc-$role.json
log=$(mktemp)

pids=()
cleanup() {
	# A stopped process only acts on the signal once it is continued.
	kill "${pids[@]}" 2>/dev/null || true
	kill -CONT "${pids[@]}" 2>/dev/null || true
	wait 2>/dev/null || true
	rm -f "$log"
}
trap cleanup EXIT

die() {
	echo "$0: $*" >&2
	exit 1
}

# Start a binary stopped, so the observer can attach before its first
# syscall. exec keeps the PID, so the observer sees the binary itself.
start_paused() {
	sh -c 'kill -STOP $$; exec "$0"' "$1" >/dev/null &
}

wait_stopped() {
	local state
	while :; do
		state=$(ps -o stat= -p "$1") ||
			die "process $1 exited before it could be observed"
		case $state in *T*) return ;; esac
		sleep 0.01
	done
}

# Workloads open their input files relative to the variant directory.
cd "$root/$workload/$dir"

# Both start stopped; the producer is released first, as before.
start_paused "$bin/$workload/$prefix-$ipc-producer"
producer=$!
pids+=("$producer")
start_paused "$bin/$workload/$prefix-$ipc-consumer"
consumer=$!
pids+=("$consumer")
wait_stopped "$producer"
wait_stopped "$consumer"

case $role in
consumer) targets=("$consumer") ;;
producer) targets=("$producer") ;;
both) targets=("$producer:producer" "$consumer:consumer") ;;
esac

# Attach the observer before the targets make their first syscall.
$sudo "$bin/observer/observer" "${targets[@]}" >"$out" 2>"$log" &
observer=$!
pids+=("$observer")
until grep -q '^Watching ' "$log"; do
	kill -0 "$observer" 2>/dev/null || {
		cat "$log" >&2
		die "observer failed to start"
	}
	sleep 0.05
done

kill -CONT "$producer"
sleep 0.5
kill -CONT "$consumer"

wait "$consumer" "$producer" || true
# The observer reports the last interval and stops once its targets exit.
status=0
wait "$observer" || status=$?
cat "$log" >&2
[ "$status" -eq 0 ] || die "observer exited with status $status"

echo "Observer output: $out ($(wc -l <"$out") samples)"
