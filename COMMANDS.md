```bash
# Build example
bazel build //example:counter

# Start a quiet process to watch
sleep 100 &

# Run example on the last background process
sudo ./bazel-bin/example/counter $!

# Run example on the newest bash shell
sudo ./bazel-bin/example/counter $(pgrep -n bash)

# Show the PID of the current shell
echo $$

# Read bpf_printk() output from the kernel
sudo cat /sys/kernel/tracing/trace_pipe

# Look up a syscall number (e.g. write)
ausyscall write

# Restore the original example files
git checkout example/

# Build observer
bazel build //observer

# Run observer on a process
sudo ./bazel-bin/observer/observer <PID>

# Run observer on the newest bash shell and save output to a file
sudo ./bazel-bin/observer/observer $(pgrep -n bash) > out.json

# Build everything (observer + all workloads)
bazel build //...

# Run a workload with the observer (output goes to results/)
# ./run.sh <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]
./run.sh market-data shm
./run.sh cpu-intensive unix producer
./run.sh io-intensive net consumer

# Watch observer output live while it runs
tail -f results/market-data-shm-consumer.json

# Run ALL combinations for the report (18 files in results/)
for w in market-data cpu-intensive io-intensive; do
  for i in shm unix net; do
    ./run.sh $w $i consumer
    ./run.sh $w $i producer
  done
done
```

## Testing the observer

```bash
# Check it loads (verifier OK) on a quiet process -> expect all zeros
sleep 1000 &
sudo ./bazel-bin/observer/observer $!

# Run the observer on the newest python3 test process (use in a 2nd terminal)
sudo ./bazel-bin/observer/observer $(pgrep -n python3)

# Test: slow syscalls -> ~20 calls/s, almost all in the last box (>=10ms)
python3 -c 'import time; [time.sleep(0.05) for _ in iter(int,1)]'

# Test: medium syscalls -> most calls in the <1ms box
python3 -c 'import time; [time.sleep(0.0005) for _ in iter(int,1)]'

# Test: fast syscalls -> ~10000 calls/s in the first box (<10us), ~10 in the last
python3 -c 'import os,time
while 1:
    [os.getpid() for _ in range(1000)]; time.sleep(0.1)'

# Test: errors -> syscall_errors ~100/s (stat on a missing file fails)
python3 -c 'import os,time; [(os.path.exists("/nope"), time.sleep(0.01)) for _ in iter(int,1)]'

# Test: threads -> ~80 calls/s (4x the slow test), checks the per-thread map
python3 -c 'import threading,time; [threading.Thread(target=lambda: [time.sleep(0.05) for _ in iter(int,1)]).start() for _ in range(4)]'

# Test: several processes at once -> one line per PID each second, with "role"
sleep 1000 & a=$!; python3 -c 'import time; [time.sleep(0.05) for _ in iter(int,1)]' & b=$!
sudo ./bazel-bin/observer/observer "$a:idle" "$b:sleeper"

# Test: process tree (-t) -> children appear with "ppid"/"root", end with "exited":true
bash -c 'while :; do ls >/dev/null; sleep 0.5; done' & t=$!
sudo ./bazel-bin/observer/observer -t "$t"

# Producer and consumer in one run -> results/<workload>-<ipc>-both.json
./run.sh market-data unix both

# Test: per-syscall breakdown -> "syscalls" shows getpid ~10000/s and clock_nanosleep ~10/s
python3 -c 'import os,time
while 1:
    [os.getpid() for _ in range(1000)]; time.sleep(0.1)'

# Test: slowest syscalls -> "slowest" lists clock_nanosleep (~50000us) with a python stack
python3 -c 'import time; [time.sleep(0.05) for _ in iter(int,1)]'

# Top 3 slowest per interval, only calls of at least 1 ms
sudo ./bazel-bin/observer/observer -n 3 -T 1000 <PID>

# Pretty-print the slowest syscalls of a results file
jq -c '.slowest[] | {syscall, duration_us, stack: .stack[:3]}' results/market-data-unix-consumer.json

# Compare with strace (Ctrl+C after a few seconds; prints totals and errors)
sudo strace -c -f -p <PID>

# List loaded BPF maps
sudo bpftool map list

# syscall_start should stay small (only threads currently inside a syscall)
sudo bpftool map dump name syscall_start

# stats: one value per CPU
sudo bpftool map dump name stats

# Read bpf_printk() debug output
sudo cat /sys/kernel/tracing/trace_pipe

# Check code formatting (no output = OK; use -i instead of --dry-run to fix)
clang-format --dry-run observer/observer.bpf.c observer/main.c

# Real workloads: socket variants should show more syscalls than shm
./run.sh market-data shm
./run.sh market-data unix
cat results/market-data-shm-consumer.json
cat results/market-data-unix-consumer.json
```

Sanity checks on every output line:

- the 5 histogram boxes add up to `syscall_count`
- `start_failures` is 0
- `unmatched_exits` is only non-zero in the first second
- numbers stay roughly steady each second (if they keep growing, `stats_sub` is wrong)
