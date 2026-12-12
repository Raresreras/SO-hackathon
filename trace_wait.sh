#!/bin/bash
# Build the observer, wait until a matching process starts, then trace it.
#
# Usage: ./trace_wait.sh [-f] [-o FILE] [-r ROLE] [-- OBSERVER_OPTS...] <name>
#   name       process name to wait for (exact match, as in `pgrep -x`)
#   -f         match <name> as a pattern against the full command line instead
#   -o FILE    write the observer's JSON output to FILE (default: stdout)
#   -r ROLE    label to put in the "role" field of each JSON line
#   OBSERVER_OPTS are passed to the observer, e.g. -t, -n 3, -T 1000
#
# Examples:
#   ./trace_wait.sh md-unix-consumer
#   ./trace_wait.sh -o out.json -- -t -n 3 python3
#   ./trace_wait.sh -f 'python3 .*server.py'
#
# Start the program in another terminal after this prints "Waiting for".
# The observer stops by itself once the process exits (or with Ctrl+C).

set -euo pipefail

usage() {
	sed -n '4,10s/^# \{0,1\}//p' "$0" >&2
	exit 1
}

match=-x
out=
role=
obs_opts=()

while [ $# -gt 0 ]; do
	case $1 in
	-f) match=-f ;;
	-o) [ $# -ge 2 ] || usage; out=$2; shift ;;
	-r) [ $# -ge 2 ] || usage; role=$2; shift ;;
	-h | --help) usage ;;
	--)
		shift
		# Everything up to the last argument goes to the observer.
		[ $# -ge 1 ] || usage
		while [ $# -gt 1 ]; do obs_opts+=("$1"); shift; done
		break
		;;
	-*) usage ;;
	*) break ;;
	esac
	shift
done
[ $# -eq 1 ] || usage
name=$1

sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=
# Ask for the password before waiting, so tracing starts right away.
[ -z "$sudo" ] || sudo -v

root=$(cd "$(dirname "$0")" && pwd)
# Resolve the output path before changing directory.
if [ -n "$out" ]; then
	mkdir -p "$(dirname "$out")"
	out=$(cd "$(dirname "$out")" && pwd)/$(basename "$out")
fi
cd "$root"

echo "Building observer..." >&2
bazel build //observer >&2

ppid_of() {
	awk '/^PPid:/ { print $2 }' "/proc/$1/status" 2>/dev/null
}

# This script and its ancestors (e.g. sudo): with -f, their command lines
# contain the pattern too.
ours=" "
p=$$
while [ -n "$p" ] && [ "$p" -gt 0 ]; do
	ours+="$p "
	p=$(ppid_of "$p") || break
done

# True if $1 is this script, an ancestor or a descendant of it, or is gone
# (short-lived helpers of this script exit before they can be checked).
is_ours() {
	local p=$1
	case $ours in *" $p "*) return 0 ;; esac
	while [ "$p" -gt 1 ]; do
		[ "$p" = "$$" ] && return 0
		p=$(ppid_of "$p")
		[ -n "$p" ] || return 0
	done
	return 1
}

# Newest matching process that is not ours.
find_target() {
	local pids p found=
	mapfile -t pids < <(pgrep "$match" -- "$name" || true)
	for p in "${pids[@]}"; do
		is_ours "$p" || found=$p
	done
	[ -n "$found" ] && echo "$found"
}

echo "Waiting for a process matching '$name'..." >&2
until pid=$(find_target); do
	sleep 0.01
done
echo "Found PID $pid: $(ps -o args= -p "$pid" 2>/dev/null || echo '?')" >&2

target=$pid
[ -z "$role" ] || target=$pid:$role

cmd=($sudo "$root/bazel-bin/observer/observer" "${obs_opts[@]}" "$target")
if [ -n "$out" ]; then
	echo "Writing to $out" >&2
	"${cmd[@]}" >"$out"
	echo "Observer output: $out ($(wc -l <"$out") samples)" >&2
else
	exec "${cmd[@]}"
fi
