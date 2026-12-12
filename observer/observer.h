/* Types shared by observer.bpf.c and main.c. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5

/* Syscall numbers tracked individually (x86_64 has ~460). */
#define MAX_SYSCALLS 512

/* Frames kept for each user-space stack trace. */
#define MAX_STACK_DEPTH 20

#define TASK_COMM_LEN 16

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
};

/* Per-syscall counters, indexed by syscall number. */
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
	__u32 tid;
	__u32 syscall_id;
	/* Bytes written to stack by bpf_get_stack(), or a negative error. */
	__s32 stack_size;
	char comm[TASK_COMM_LEN];
	/* User-space return addresses, innermost first. */
	__u64 stack[MAX_STACK_DEPTH];
};

#endif /* OBSERVER_H */
