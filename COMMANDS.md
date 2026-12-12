# Commands

## `run_to.sh`: run workloads into a custom folder

Builds everything (`bazel build //...`), then runs `run.sh` with the observer
output written to the folder you choose instead of `results/`. The folder is
created if missing; relative paths are taken from the current directory.

```bash
# Usage: ./run_to.sh <out-dir> [<workload> <ipc> [role]]

# All 18 runs (3 workloads x 3 IPC types x consumer/producer)
./run_to.sh results-bonus

# A single run -> results-bonus/market-data-unix-both.json
./run_to.sh results-bonus market-data unix both
```

`workload`, `ipc` and `role` take the same values as in `run.sh`. Under the
hood it sets `RESULTS_DIR`, which `run.sh` also accepts directly:

```bash
RESULTS_DIR=results-bonus ./run.sh market-data shm
```

## `trace_wait.sh`: wait for a process, then trace it

Builds the observer, asks for the `sudo` password up front, then waits until a
matching process starts and attaches the observer to it. The observer stops
once the process exits (or with Ctrl+C).

```bash
# Usage: ./trace_wait.sh [-f] [-o FILE] [-r ROLE] [-- OBSERVER_OPTS...] <name>
#   -f         match <name> against the full command line (default: exact process name)
#   -o FILE    write the JSON output to FILE (default: stdout)
#   -r ROLE    label for the "role" field of each JSON line
#   OBSERVER_OPTS go to the observer: -t, -n N, -T USEC

# Wait for a process named md-unix-consumer
./trace_wait.sh md-unix-consumer

# Match on the full command line
./trace_wait.sh -f 'python3 .*server.py'

# Save to a file, label it, and pass options to the observer
./trace_wait.sh -o out.json -r consumer -- -t -n 3 python3
```

Start the program in another terminal once the script prints
`Waiting for a process matching ...`. The script polls every 10 ms, so the
first few milliseconds of syscalls are missed; use `run.sh` when the trace must
start from the very first syscall.
