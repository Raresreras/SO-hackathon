# eBPF Observer

```
▄▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄     ▄▄▄▄▄▄▄▄▄     ▄▄▄▄▄▄▄▄ 
▐▓▓▓▓▓▓▓▓▌ ▐▓▓▓▓▓▓▓█▄  ▐▓▓▓▓▓▓▓▓▓█▄  ▐▓▓▓▓▓▓▓▓▌
▐▒▒▒▌▀▀▀▀  ▐▒▒▒▌ ▀▒▒▒█ ▐▒▒▒▌   ▀▒▒▒▌ ▐▒▒▒▌▀▀▀▀ 
▐░░░░░░▌   ▐░░░▌▄▄░░▀  ▐░░░▌   ▄░░░▌ ▐░░░░░░▌  
▐▓▓▓▓▓▓▌   ▐▓▓▓▌▀▀█▓▄  ▐▓▓▓▓▓▓▓▓▓▓▌  ▐▓▓▓▓▓▓▌  
▐▒▒▒▌▄▄▄▄  ▐▒▒▒▌ ▄▒▒▒█ ▐▒▒▒▌▀▀▀▀▀▀   ▐▒▒▒▌     
▐░░░░░░░░▌ ▐░░░░░░░█▀  ▐░░░▌         ▐░░░▌     
▀▀▀▀▀▀▀▀   ▀▀▀▀▀▀▀     ▀▀▀           ▀▀▀      
```

## Students

- Pislariu Rares-Ioan
- Mares Calin-Stefan

## Setup

1. **ThinkPad T580**
   - CPU: Intel i5-8250U
   - Memory: 32 GB DDR4
   - OS: Arch Linux
   - File system: ext4

2. **ThinkPad T14 Gen 1**
   - CPU: Intel i5-10310U
   - Memory: 16 GB DDR4
   - OS: openSUSE Tumbleweed
   - File system: Btrfs

## Objective

The goal of this project is to design, implement, and evaluate a fast Linux system call observer using eBPF and libbpf, and to use its kernel-level telemetry.

## Results

### Thinkpad T14 G1
 
 Workload | IPC | Windows | Syscalls | Errors | Main calls (count) |
|---|---|---:|---:|---:|---|
| market-data | shm | 1 | 43 | 2 | startup calls only |
| market-data | unix | 1 | 142 | 2 | recvfrom 101 |
| market-data | net | 1 | 142 | 2 | recvfrom 101 |
| cpu-intensive | shm | 105 | 43 | 2 | startup and exit calls only |
| cpu-intensive | unix | 23 | 51 | 2 | readv 10 |
| cpu-intensive | net | 13 | 10,042 | 2 | recvfrom 10,001 |
| io-intensive | shm | 36 | 30,014 | 2 | write 10,066, fsync 10,001, futex 9,903 |
| io-intensive | unix | 55 | 30,110 | 2 | write 10,066, fsync 10,001, recvfrom 10,001 |
| io-intensive | net | 49 | 30,112 | 2 | write 10,066, fsync 10,001, recvfrom 10,003 |

![Total syscalls comparison (T14)](media/t14/comparison.jpg)

#### Market Data
![market-data net consumer (T14)](media/t14/market-data-net-consumer.jpg)
![market-data shm consumer (T14)](media/t14/market-data-shm-consumer.jpg)
![market-data unix consumer (T14)](media/t14/market-data-unix-consumer.jpg)

#### CPU-Intensive
![cpu-intensive net consumer (T14)](media/t14/cpu-intensive-net-consumer.jpg)
![cpu-intensive shm consumer (T14)](media/t14/cpu-intensive-shm-consumer.jpg)
![cpu-intensive unix consumer (T14)](media/t14/cpu-intensive-unix-consumer.jpg)

#### IO-Intensive
![io-intensive net consumer (T14)](media/t14/io-intensive-net-consumer.jpg)
![io-intensive shm consumer (T14)](media/t14/io-intensive-shm-consumer.jpg)
![io-intensive unix consumer (T14)](media/t14/io-intensive-unix-consumer.jpg)

### Thinkpad T580

| Workload | IPC | Windows | Syscalls | Errors | Main calls (count) |
|---|---|---:|---:|---:|---|
| market-data | shm | 1 | 43 | 2 | startup calls only |
| market-data | unix | 1 | 142 | 2 | recvfrom 101 |
| market-data | net | 1 | 142 | 2 | recvfrom 101 |
| cpu-intensive | shm | 142 | 43 | 2 | startup and exit calls only |
| cpu-intensive | unix | 27 | 51 | 2 | readv 10 |
| cpu-intensive | net | 14 | 10,042 | 2 | recvfrom 10,001 |
| io-intensive | shm | 21 | 30,014 | 2 | write 10,066, fsync 10,001, futex 9,903 |
| io-intensive | unix | 21 | 30,110 | 2 | write 10,066, fsync 10,001, recvfrom 10,001 |
| io-intensive | net | 20 | 30,112 | 2 | write 10,066, fsync 10,001, recvfrom 10,003 |

![Total syscalls comparison (T580)](media/t580/comparison.png)

#### Market Data
![market-data net consumer (T580)](media/t580/market-data-net-consumer.png)
![market-data shm consumer (T580)](media/t580/market-data-shm-consumer.png)
![market-data unix consumer (T580)](media/t580/market-data-unix-consumer.png)

#### CPU-Intensive
![cpu-intensive net consumer (T580)](media/t580/cpu-intensive-net-consumer.png)
![cpu-intensive shm consumer (T580)](media/t580/cpu-intensive-shm-consumer.png)
![cpu-intensive unix consumer (T580)](media/t580/cpu-intensive-unix-consumer.png)

#### IO-Intensive
![io-intensive net consumer (T580)](media/t580/io-intensive-net-consumer.png)
![io-intensive shm consumer (T580)](media/t580/io-intensive-shm-consumer.png)
![io-intensive unix consumer (T580)](media/t580/io-intensive-unix-consumer.png)

### BTRFS vs EXT4 speed

![Tool comparison chart (T14)](media/t14/tool_comparison_t14.png)
![Tool comparison chart (T580)](media/t580/tool_comparison_t580.png)

We can see that the btrfs file-system has worse results when compared to an ext4 file-system, especially for our observer.

## Why does shm behave differently from the sockets?

We can see that the shm method has a far lower syscall than the other 2, especially in the *market-data* test and the *cpu-intensive* test. Another behaviour difference that we can observe are the main syscalls used: shm uses *futex* mostly while sockets use *recvfrom*.  
Shm will directly use memory allocated between the 2 processes, so we will have more context switches only at a higher io-load since it will need to grow memory areas (*brk*) or allocate new memory areas (*mmap*). When we have intensive-io apps, the shared memory method is faster due to the lower overhead over the whole data transmission.

## Cpu-intensive vs IO-intensive histograms

## Bonus features

### 1. Producer - Consumer

A producer reads updates from a file and places them in a bounded buffer; a consumer removes them and updates an in-memory hashmap. A mutex makes buffer access atomic, condition variables make each side sleep while the buffer is full or empty, and counters detect those states. The same logic is implemented three times — shared memory with a circular array, a Unix stream socket, and a TCP socket — so only the transport (and therefore the syscall behavior) differs.

### 2. Process tree

With -t, the observer follows an entire process tree instead of a single PID. A sched_process_fork hook adds any child whose parent is already observed, and because the hook runs before the child is scheduled, none of its syscalls are missed;

### 3. Per-syscall breakdown

The per-syscall breakdown uses a per-CPU BPF hash map keyed by (tgid, syscall number), storing call, error and duration totals. Each sys_exit updates the matching entry, with no synchronization needed.

### 4. Top N slowest syscalls

For the slowest syscalls, the kernel sends those exceeding a threshold through a 256 KB ring buffer, with thread, name, return value and user-space stack (bpf_get_stack). User space keeps the N slowest per process per interval and symbolizes stacks immediately, while the process is alive.

### 5. User-space stack trace for slow syscalls

For each slow syscall, bpf_get_stack(BPF_F_USER_STACK) follows frame pointers and returns up to 20 addresses. User space stops at the first zero or non-user address, maps each through /proc/PID/maps to a file offset, and resolves it using the ELF .symtab/.dynsym symbols.

### 6. Script to plot the results

`scripts/plot_results.py` automates running the workloads and plotting the observer output using Python and `matplotlib`. By default, it loops through every workload (`market-data`, `cpu-intensive`, `io-intensive`) and IPC (`shm`, `unix`, `net`) combination via `run.sh`.  
After collecting the data it generates a two-panel chart per run (syscalls and errors over time, plus the 5-bucket duration histogram) in `results/plots/`. It also produces `comparison.png`, a bar chart comparing total syscalls across all runs.

### 7. Script to compare to other tools available on the system

`scripts/compare_tools.py` benchmarks our eBPF observer against a normal run (with no tracing tool attached), `strace -c`, `perf trace -s`, and `bpftrace` on the same workload (`io-intensive` / `unix` by default, configurable via `--workload` and `--ipc`). For each tool, it starts the producer, times the consumer with `time.perf_counter()`, and parses total syscalls and errors from the tool's output, skipping any tool not installed on the system.  
At the end of the run, it saves a two-panel chart to `results/plots/tool_comparison.png` comparing runtime overhead and counting accuracy.

## LLM-use

This program contains code generated with LLMs. The initial single consumer-producer was replaced to a multiple consumer-producer at the eBPF map level via agentic AI models.  
These changes have been made while offering feedback to the LLMs based on what behaviour the code should have and what guidelines should be followed. LLMs were only used for implementation, architectural decisions were made with humans in the loop.  
The scripts have been mostly generated with AI but fine-tuned to work in our case (paths, output, config etc.).  
LLMs also played a big role in debugging, both in operations (fixed merge conflicts) but also in the code side (fixed and modified the run.sh script).  
Documentation was assisted by AI for formatting and grammar checking.
