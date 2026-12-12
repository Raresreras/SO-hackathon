/* Types shared by observer.bpf.c and main.c. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5

/* Maximum number of processes (thread groups) observed at the same time. */
#define MAX_TARGETS 1024

/* Syscall numbers tracked individually (x86_64 has ~460). */
#define MAX_SYSCALLS 512

/* (process, syscall) pairs tracked by the per-syscall breakdown. */
#define MAX_SYSCALL_SLOTS 16384

/* Frames kept for each user-space stack trace. */
#define MAX_STACK_DEPTH 20

#define TASK_COMM_LEN 16

/* One observed process, keyed by tgid in the `targets` map. */
struct target_info {
	/* PID given on the command line this process descends from. */
	__u32 root_tgid;
	/* Observed parent (0 for processes given on the command line). */
	__u32 parent_tgid;
	/* Set by the kernel side when the last thread of the process exits. */
	__u32 exited;
	__u32 pad;
};

struct syscall_stats {
	/* Completed syscalls, bucketed by duration. */
	__u64 duration_hist[SYSCALL_HIST_BUCKETS];
	/* Negative return values. */
	__u64 errors;
	/* Exits without a recorded entry. */
	__u64 unmatched_exits;
	/* Entry timestamps that could not be stored. */
	__u64 start_failures;
	/* Slow-syscall events lost because the ring buffer was full. */
	__u64 slow_events_dropped;

	/* A thread of the process left a CPU (sched_switch). */
	__u64 ctx_switches;
	/* It blocked (counted like nvcsw in /proc/PID/status). */
	__u64 voluntary_ctx_switches;
	/* It was preempted while still runnable (nivcsw). */
	__u64 involuntary_ctx_switches;
	/* A thread of the process moved to another CPU (sched_migrate_task). */
	__u64 cpu_migrations;
	/* Lifecycle events lost because the ring buffer was full. */
	__u64 thread_events_dropped;
};

enum thread_event_type {
	THREAD_START = 1,
	THREAD_EXIT = 2,
};

/* Thread creation or exit, sent to user space through a ring buffer. */
struct thread_event {
	__u32 type; /* enum thread_event_type */
	__u32 tgid;
	__u32 tid;
	/* THREAD_START: the thread that created it. */
	__u32 parent_tid;
	/* THREAD_EXIT: exit status, encoded as for wait(2). */
	__s32 exit_code;
	/*
	 * THREAD_START: first thread of a new observed process (-t).
	 * THREAD_EXIT: last thread of the process.
	 */
	__u32 process_boundary;
	char comm[TASK_COMM_LEN];
};

/* Key of the per-syscall breakdown: one slot per process and syscall. */
struct syscall_id_key {
	__u32 tgid;
	__u32 id;
};

/* Per-syscall counters of one process. */
struct syscall_id_stats {
	__u64 count;
	__u64 errors;
	/* Sum of durations, ns. */
	__u64 total_ns;
};

/* One slow syscall, sent to user space through the ring buffer. */
struct slow_event {
	__u64 duration_ns;
	__s64 ret;
	__u32 tgid;
	__u32 tid;
	__u32 syscall_id;
	/* Bytes written to stack by bpf_get_stack(), or a negative error. */
	__s32 stack_size;
	char comm[TASK_COMM_LEN];
	/* User-space return addresses, innermost first. */
	__u64 stack[MAX_STACK_DEPTH];
};

#endif /* OBSERVER_H */
