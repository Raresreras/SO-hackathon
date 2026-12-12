#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

#define PF_EXITING 0x00000004

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/*
 * Observed processes, keyed by tgid. User space inserts the PIDs given on
 * the command line; with follow_children set, on_fork adds every process
 * they create, so a whole process tree is observed.
 */
const volatile bool follow_children;

/*
 * Syscalls at least this long are sent to user space as slow_event, with a
 * user-space stack trace. User space raises it during an interval so that
 * only calls that can still enter a top-N list are sent. U64_MAX disables
 * the events.
 */
volatile __u64 report_min_ns = ~0ULL;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TARGETS);
	__type(key, __u32); /* tgid */
	__type(value, struct target_info);
} targets SEC(".maps");

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

/* Per-process statistics, one slot per CPU. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_TARGETS);
	__type(key, __u32); /* tgid */
	__type(value, struct syscall_stats);
} stats SEC(".maps");

/* Per-syscall breakdown of every observed process. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_SYSCALL_SLOTS);
	__type(key, struct syscall_id_key);
	__type(value, struct syscall_id_stats);
} syscall_stats_by_id SEC(".maps");

/* Slow syscalls, consumed by user space. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} slow_events SEC(".maps");

/* thread_start / thread_exit events, consumed by user space. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} thread_events SEC(".maps");

static __always_inline bool is_target(__u64 pid_tgid)
{
	__u32 tgid = pid_tgid >> 32;
	struct target_info *info = bpf_map_lookup_elem(&targets, &tgid);

	return info && !info->exited;
}

/* This CPU's stats for the process, created on first use. */
static __always_inline struct syscall_stats *stats_of(__u32 tgid)
{
	struct syscall_stats zero = {};
	struct syscall_stats *s;

	s = bpf_map_lookup_elem(&stats, &tgid);
	if (s)
		return s;

	bpf_map_update_elem(&stats, &tgid, &zero, BPF_NOEXIST);
	return bpf_map_lookup_elem(&stats, &tgid);
}

static __always_inline struct syscall_stats *this_cpu_stats(__u64 pid_tgid)
{
	return stats_of(pid_tgid >> 32);
}

/* An observed process that still has live threads. */
static __always_inline bool tgid_observed(__u32 tgid)
{
	struct target_info *info = bpf_map_lookup_elem(&targets, &tgid);

	return info && !info->exited;
}

static __always_inline void emit_thread_event(__u32 type, __u32 tgid,
					      __u32 tid, __u32 parent_tid,
					      __s32 exit_code, __u32 boundary,
					      const char *comm)
{
	struct thread_event *e;
	struct syscall_stats *s;

	e = bpf_ringbuf_reserve(&thread_events, sizeof(*e), 0);
	if (!e) {
		s = stats_of(tgid);
		if (s)
			s->thread_events_dropped++;
		return;
	}

	e->type = type;
	e->tgid = tgid;
	e->tid = tid;
	e->parent_tid = parent_tid;
	e->exit_code = exit_code;
	e->process_boundary = boundary;
	bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), comm);
	bpf_ringbuf_submit(e, 0);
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

/* Count the call in its (process, syscall) slot of the breakdown. */
static __always_inline void record_by_id(struct trace_event_raw_sys_exit *ctx,
					 __u64 pid_tgid, __u64 duration)
{
	struct syscall_id_key key = {.tgid = pid_tgid >> 32};
	struct syscall_id_stats zero = {};
	struct syscall_id_stats *s;

	if (ctx->id < 0 || ctx->id >= MAX_SYSCALLS)
		return;
	key.id = ctx->id;

	s = bpf_map_lookup_elem(&syscall_stats_by_id, &key);
	if (!s) {
		bpf_map_update_elem(&syscall_stats_by_id, &key, &zero,
				    BPF_NOEXIST);
		s = bpf_map_lookup_elem(&syscall_stats_by_id, &key);
		if (!s)
			return;
	}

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
	e->tgid = pid_tgid >> 32;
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
		stats = this_cpu_stats(pid_tgid);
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

	// pid isnt the target
	if (!is_target(pid_tgid))
		return 0;

	stats = this_cpu_stats(pid_tgid);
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

	record_by_id(ctx, pid_tgid, duration);

	if (duration >= report_min_ns)
		report_slow(ctx, stats, pid_tgid, duration);

	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* TODO 4: Remove the exiting target thread's entry from syscall_start. */
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;
	struct task_struct *task;
	struct target_info *info;
	bool last;

	info = bpf_map_lookup_elem(&targets, &tgid);
	if (!info || info->exited)
		return 0;

	// Delete the entry
	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	/*
	 * do_exit() decrements signal->live before this tracepoint, so it is 0
	 * only for the last thread of the process. Mark the process as exited;
	 * user space reports its last interval and then removes it.
	 */
	task = (struct task_struct *)bpf_get_current_task();
	last = BPF_CORE_READ(task, signal, live.counter) == 0;
	emit_thread_event(THREAD_EXIT, tgid, (__u32)pid_tgid, 0,
			  BPF_CORE_READ(task, exit_code), last, task->comm);
	if (last)
		info->exited = 1;

	return 0;
}

/*
 * A new task was created. Threads share the tgid of their creator and are
 * already covered (only a thread_start event is sent); with -t, a new
 * process whose parent is observed is added to targets. Runs before the child is first scheduled, so none of its
 * syscalls are missed.
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 parent_tgid = parent->tgid;
	__u32 child_tgid = child->tgid;
	struct target_info *pinfo;
	struct target_info info = {};

	pinfo = bpf_map_lookup_elem(&targets, &parent_tgid);
	if (!pinfo || pinfo->exited)
		return 0;

	if (parent_tgid == child_tgid) {
		emit_thread_event(THREAD_START, child_tgid, child->pid,
				  parent->pid, 0, 0, child->comm);
		return 0;
	}

	if (!follow_children)
		return 0;

	info.root_tgid = pinfo->root_tgid;
	info.parent_tgid = parent_tgid;
	bpf_map_update_elem(&targets, &child_tgid, &info, BPF_ANY);
	emit_thread_event(THREAD_START, child_tgid, child->pid, parent->pid, 0,
			  1, child->comm);

	return 0;
}

/*
 * prev leaves the CPU. Runs for every task in the system, so the targets
 * lookup comes first.
 */
SEC("tp_btf/sched_switch")
int BPF_PROG(on_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next, unsigned int prev_state)
{
	__u32 tgid = prev->tgid;
	struct syscall_stats *s;

	/* The final switch of an exiting thread is not counted by /proc. */
	if (!tgid_observed(tgid) || (prev->flags & PF_EXITING))
		return 0;

	s = stats_of(tgid);
	if (!s)
		return 0;

	s->ctx_switches++;
	/* Same rule as the kernel's nvcsw / nivcsw. */
	if (!preempt && prev_state)
		s->voluntary_ctx_switches++;
	else
		s->involuntary_ctx_switches++;
	return 0;
}

/* p moves to another CPU; runs in the context of whoever moves it. */
SEC("tp_btf/sched_migrate_task")
int BPF_PROG(on_migrate, struct task_struct *p, int dest_cpu)
{
	__u32 tgid = p->tgid;
	struct syscall_stats *s;

	if (!tgid_observed(tgid))
		return 0;

	s = stats_of(tgid);
	if (s)
		s->cpu_migrations++;
	return 0;
}
