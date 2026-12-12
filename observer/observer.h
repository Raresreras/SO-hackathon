/* Types shared by observer.bpf.c and main.c. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5

/* Maximum number of processes (thread groups) observed at the same time. */
#define MAX_TARGETS 1024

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
};

#endif /* OBSERVER_H */
