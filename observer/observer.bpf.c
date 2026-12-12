#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 target_tgid;

/*
 * Syscalls at least this long are sent to user space as slow_event, with a
 * user-space stack trace. User space raises it during an interval to the
 * duration of the N-th slowest call seen so far, so only calls that can
 * still enter the top N are sent. U64_MAX disables the events.
 */
volatile __u64 report_min_ns = ~0ULL;

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

/* Per-syscall breakdown, indexed by syscall number. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, struct syscall_id_stats);
} syscall_stats_by_id SEC(".maps");

/* Slow syscalls, consumed by user space. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} slow_events SEC(".maps");

static __always_inline bool is_target(__u64 pid_tgid)
{
	return (pid_tgid >> 32) == target_tgid;
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline __u32 duration_bucket(__u64 ns)
{
	/* TODO 1: Map ns to a bucket: <10us, <100us, <1ms, <10ms, >=10ms. */

	if (ns < 10 * NSEC_PER_USEC) {
		return 0;
	} else if (ns < 100 * NSEC_PER_USEC) {
		return 1;
	} else if (ns < 1000 * NSEC_PER_USEC) {
		return 2;
	} else if (ns < 10 * NSEC_PER_MSEC) {
		return 3;
	}
	return 4; // >= 10ms case
}

/* Count the call in its syscall's slot of the per-syscall breakdown. */
static __always_inline void record_by_id(struct trace_event_raw_sys_exit *ctx,
					 __u64 duration)
{
	struct syscall_id_stats *s;
	__u32 id = ctx->id;

	if (ctx->id < 0 || id >= MAX_SYSCALLS)
		return;

	s = bpf_map_lookup_elem(&syscall_stats_by_id, &id);
	if (!s)
		return;

	s->count++;
	s->total_ns += duration;
	if (ctx->ret < 0)
		s->errors++;
}

/* Send a slow syscall, with its user-space stack, to user space. */
static __always_inline void report_slow(struct trace_event_raw_sys_exit *ctx,
					struct syscall_stats *stats,
					__u64 pid_tgid, __u64 duration)
{
	struct slow_event *e;

	e = bpf_ringbuf_reserve(&slow_events, sizeof(*e), 0);
	if (!e) {
		stats->slow_events_dropped++;
		return;
	}

	e->duration_ns = duration;
	e->ret = ctx->ret;
	e->tid = (__u32)pid_tgid;
	e->syscall_id = ctx->id;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	e->stack_size = bpf_get_stack(ctx, e->stack, sizeof(e->stack),
				      BPF_F_USER_STACK);

	bpf_ringbuf_submit(e, 0);
}

// Close to a producer
SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(void *ctx)
{
	/*
	 * TODO 2: If the current thread belongs to target_tgid, store the
	 * entry timestamp (bpf_ktime_get_ns()) in syscall_start, keyed by
	 * pid_tgid. Increment start_failures if the update fails.
	 */

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct syscall_stats *stats;
	__u64 ts;

	if (!is_target(pid_tgid)) {
		return 0;
	}

	// Remember when this thread enter the kernel space
	ts = bpf_ktime_get_ns();

	if (bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY)) {
		// couldnt save it
		// count the failure
		stats = this_cpu_stats();
		if (stats)
			stats->start_failures++;
	}

	return 0;
}

// Close to a consumer
SEC("tracepoint/raw_syscalls/sys_exit")
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	/*
	 * TODO 3: For target threads:
	 *  - look up the entry timestamp; if missing, increment unmatched_exits
	 *  - compute the duration, delete the entry from syscall_start
	 *  - increment the matching duration_hist bucket
	 *  - increment errors if ctx->ret < 0
	 */

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct syscall_stats *stats;
	__u64 *start;
	__u64 duration;
	__u32 b;

	// pid isnt the target
	if (!is_target(pid_tgid))
		return 0;

	stats = this_cpu_stats();
	if (!stats)
		return 0;

	// Remember when this thread enter the kernel space
	start = bpf_map_lookup_elem(&syscall_start, &pid_tgid);
	if (!start) {
		// Started before we attached
		// no start time
		stats->unmatched_exits++;
		return 0;
	}

	duration = bpf_ktime_get_ns() - *start;

	// Deleting the entry
	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	int bucket = duration_bucket(duration);

	if (bucket < SYSCALL_HIST_BUCKETS) {
		stats->duration_hist[bucket]++;
	}

	if (ctx->ret < 0) {
		stats->errors++;
	}

	record_by_id(ctx, duration);

	if (duration >= report_min_ns)
		report_slow(ctx, stats, pid_tgid, duration);

	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* TODO 4: Remove the exiting target thread's entry from syscall_start. */
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	// Delete the entry
	if (is_target(pid_tgid))
		bpf_map_delete_elem(&syscall_start, &pid_tgid);

	return 0;
}
