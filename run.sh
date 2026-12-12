#!/bin/bash
# Usage: ./run.sh <workload> <ipc> [role]
#   workload: market-data | cpu-intensive | io-intensive
#   ipc:      shm | unix | net
#   role:     consumer (default) | producer
# Output:     results/<workload>-<ipc>-<role>.json (one JSON object per line)

set -euo pipefail

usage() {
	echo "Usage: $0 <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]" >&2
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
consumer | producer) ;;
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
out=$root/results/$workload-$ipc-$role.json
mkdir -p "$root/results"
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

# Attach the observer to the stopped target, then let the target run.
observe() {
	target=$1
	wait_stopped "$target"
	$sudo "$bin/observer/observer" "$target" >"$out" 2>"$log" &
	observer=$!
	pids+=("$observer")
	until grep -q '^Watching PID' "$log"; do
		kill -0 "$observer" 2>/dev/null || {
			cat "$log" >&2
			die "observer failed to start"
		}
		sleep 0.05
	done
	kill -CONT "$target"
}

# Workloads open their input files relative to the variant directory.
cd "$root/$workload/$dir"

# The producer must start first.
if [ "$role" = producer ]; then
	start_paused "$bin/$workload/$prefix-$ipc-producer"
	producer=$!
	pids+=("$producer")
	observe "$producer"
else
	"$bin/$workload/$prefix-$ipc-producer" >/dev/null &
	producer=$!
	pids+=("$producer")
fi
sleep 0.5

if [ "$role" = consumer ]; then
	start_paused "$bin/$workload/$prefix-$ipc-consumer"
	consumer=$!
	pids+=("$consumer")
	observe "$consumer"
else
	"$bin/$workload/$prefix-$ipc-consumer" >/dev/null &
	consumer=$!
	pids+=("$consumer")
fi

wait "$consumer" "$producer" || true
# The observer reports the last interval and stops once its target exits.
status=0
wait "$observer" || status=$?
cat "$log" >&2
[ "$status" -eq 0 ] || die "observer exited with status $status"

echo "Observer output: $out ($(wc -l <"$out") samples)"
