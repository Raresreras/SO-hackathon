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
```
