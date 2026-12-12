#define _GNU_SOURCE /* qsort_r */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"
#include "symbolize.h"
#include "syscall_names.h"

#define SAMPLE_INTERVAL_SEC 1
#define NSEC_PER_SEC 1000000000LL
#define NSEC_PER_USEC 1000ULL
#define MAX_ROLE_LEN 32

#define DEFAULT_TOP_N 5
#define MAX_TOP_N 64
#define DEFAULT_MIN_SLOW_US 10

#define MAX_FRAME_LEN 256
/* Highest user-space address on x86_64, even with 5-level page tables. */
#define MAX_USER_ADDR 0x00ffffffffffffffULL

/* A slow syscall kept for the report, with its stack already symbolized. */
struct slow_call {
	struct slow_event e;
	int nframes;
	char frames[MAX_STACK_DEPTH][MAX_FRAME_LEN];
};

/* One observed process, as tracked by user space. */
struct proc {
	__u32 tgid;
	struct target_info info;
	/* Label from the command line (e.g. "producer"), inherited by children. */
	char role[MAX_ROLE_LEN];
	/* Totals at the previous sample, to compute per-interval deltas. */
	struct syscall_stats prev;
	/* Per-syscall totals, now and at the previous sample (MAX_SYSCALLS). */
	struct syscall_id_stats *cur_id;
	struct syscall_id_stats *prev_id;
	/* Slowest syscalls of the current interval, unordered (top_n). */
	struct slow_call *top;
	int ntop;
};

static struct proc procs[MAX_TARGETS];
static int nprocs;

static volatile sig_atomic_t stopping;

static int top_n = DEFAULT_TOP_N;
static __u64 min_slow_ns = DEFAULT_MIN_SLOW_US * NSEC_PER_USEC;
static volatile __u64 *report_min_ns;
/* For the ring buffer callback, which may meet processes not seen yet. */
static const struct bpf_map *targets_map;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-t] [-n N] [-T USEC] PID[:ROLE] [PID[:ROLE]...]\n"
		"  PID[:ROLE]  process to observe, with an optional label\n"
		"              (e.g. 1234:producer 1235:consumer)\n"
		"  -t, --tree  also observe every descendant of the given "
		"PIDs,\n"
		"              both existing ones and those created later\n"
		"  -n N        report the N slowest syscalls of each process "
		"and\n"
		"              interval, with their user-space stack (default "
		"%d,\n"
		"              max %d, 0 = off)\n"
		"  -T USEC     only consider syscalls of at least USEC us for "
		"the\n"
		"              slowest list (default %d)\n",
		prog, DEFAULT_TOP_N, MAX_TOP_N, DEFAULT_MIN_SLOW_US);
}

static int parse_long(const char *str, long min, long max, long *out)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val < min || val > max)
		return -1;

	*out = val;
	return 0;
}

static int parse_pid(const char *str, pid_t *pid, const char **end_out)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || val <= 0 || val > INT_MAX)
		return -1;

	*pid = (pid_t)val;
	*end_out = end;
	return 0;
}

/* Parse "PID" or "PID:ROLE"; ROLE is limited to [A-Za-z0-9_-]. */
static int parse_target(const char *str, pid_t *pid, char *role)
{
	const char *end;
	size_t i, len;

	if (parse_pid(str, pid, &end))
		return -1;

	role[0] = '\0';
	if (*end == '\0')
		return 0;
	if (*end != ':')
		return -1;

	end++;
	len = strlen(end);
	if (len == 0 || len >= MAX_ROLE_LEN)
		return -1;
	for (i = 0; i < len; i++)
		if (!isalnum((unsigned char)end[i]) && end[i] != '_' &&
		    end[i] != '-')
			return -1;

	memcpy(role, end, len + 1);
	return 0;
}

static const char *syscall_name(__u32 id, char *buf, size_t len)
{
	size_t n = sizeof(syscall_names) / sizeof(syscall_names[0]);

	if (id < n && syscall_names[id])
		return syscall_names[id];

	snprintf(buf, len, "sys_%u", id);
	return buf;
}

/* Print s as a JSON string. */
static void print_json_str(const char *s)
{
	putchar('"');
	for (; *s; s++) {
		unsigned char c = *s;

		if (c == '"' || c == '\\')
			printf("\\%c", c);
		else if (c < 0x20)
			printf("\\u%04x", c);
		else
			putchar(c);
	}
	putchar('"');
}

/*
 * A pidfd refers to this exact process (it cannot be fooled by PID reuse)
 * and becomes readable once every thread of the process has exited, even
 * if its parent has not reaped it yet.
 */
static int open_target(pid_t pid)
{
	int fd = (int)syscall(SYS_pidfd_open, pid, 0);

	if (fd < 0)
		fprintf(stderr, "Cannot watch PID %d: %s\n", pid,
			errno == ESRCH ? "no such process (did it exit "
					 "before the observer started?)"
				       : strerror(errno));
	return fd;
}

static bool target_exited(int pidfd)
{
	struct pollfd p = {.fd = pidfd, .events = POLLIN};

	return poll(&p, 1, 0) > 0;
}

static struct proc *find_proc(__u32 tgid)
{
	int i;

	for (i = 0; i < nprocs; i++)
		if (procs[i].tgid == tgid)
			return &procs[i];
	return NULL;
}

static void free_proc(struct proc *p)
{
	free(p->cur_id);
	free(p->prev_id);
	free(p->top);
}

static struct proc *add_proc(__u32 tgid, const struct target_info *info,
			     const char *role)
{
	struct proc *p;

	if (nprocs >= MAX_TARGETS)
		return NULL;

	p = &procs[nprocs];
	memset(p, 0, sizeof(*p));
	p->tgid = tgid;
	p->info = *info;
	if (role)
		snprintf(p->role, sizeof(p->role), "%s", role);

	p->cur_id = calloc(MAX_SYSCALLS, sizeof(*p->cur_id));
	p->prev_id = calloc(MAX_SYSCALLS, sizeof(*p->prev_id));
	p->top = calloc(top_n ? top_n : 1, sizeof(*p->top));
	if (!p->cur_id || !p->prev_id || !p->top) {
		free_proc(p);
		return NULL;
	}

	nprocs++;
	return p;
}

/* Register a process in the BPF targets map and in the local table. */
static int observe(const struct bpf_map *targets, __u32 tgid, __u32 root,
		   __u32 parent, const char *role)
{
	struct target_info info = {
		.root_tgid = root,
		.parent_tgid = parent,
	};
	int err;

	if (find_proc(tgid))
		return 0;

	err = bpf_map__update_elem(targets, &tgid, sizeof(tgid), &info,
				   sizeof(info), BPF_NOEXIST);
	if (err)
		return err;

	return add_proc(tgid, &info, role) ? 0 : -ENOMEM;
}

/*
 * Add the existing descendants of a process. The kernel lists the children
 * of every thread in /proc/PID/task/TID/children; this is only used to find
 * which processes to observe, never to collect metrics.
 */
static void observe_descendants(const struct bpf_map *targets, __u32 tgid,
				__u32 root, const char *role)
{
	char path[64];
	struct dirent *de;
	DIR *dir;

	snprintf(path, sizeof(path), "/proc/%u/task", tgid);
	dir = opendir(path);
	if (!dir)
		return;

	while ((de = readdir(dir))) {
		unsigned int child;
		FILE *f;

		if (!isdigit((unsigned char)de->d_name[0]))
			continue;

		snprintf(path, sizeof(path), "/proc/%u/task/%.16s/children",
			 tgid, de->d_name);
		f = fopen(path, "r");
		if (!f)
			continue;

		while (fscanf(f, "%u", &child) == 1)
			if (!find_proc(child) &&
			    !observe(targets, child, root, tgid, role))
				observe_descendants(targets, child, root, role);
		fclose(f);
	}
	closedir(dir);
}

/* Pick up processes the kernel side added to targets since the last sample. */
static void sync_targets(const struct bpf_map *targets)
{
	__u32 key, next, *prev_key = NULL;
	struct target_info info;
	const struct proc *ancestor;
	struct proc *p;

	while (!bpf_map__get_next_key(targets, prev_key, &next, sizeof(next))) {
		key = next;
		prev_key = &key;

		if (bpf_map__lookup_elem(targets, &key, sizeof(key), &info,
					 sizeof(info), 0))
			continue;

		p = find_proc(key);
		if (p) {
			p->info = info;
			continue;
		}

		ancestor = find_proc(info.parent_tgid);
		if (!ancestor)
			ancestor = find_proc(info.root_tgid);
		add_proc(key, &info, ancestor ? ancestor->role : NULL);
	}
}

static void stats_add(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] += src->duration_hist[b];

	dst->errors += src->errors;
	dst->unmatched_exits += src->unmatched_exits;
	dst->start_failures += src->start_failures;
	dst->slow_events_dropped += src->slow_events_dropped;
	dst->ctx_switches += src->ctx_switches;
	dst->voluntary_ctx_switches += src->voluntary_ctx_switches;
	dst->involuntary_ctx_switches += src->involuntary_ctx_switches;
	dst->cpu_migrations += src->cpu_migrations;
	dst->thread_events_dropped += src->thread_events_dropped;
}

static void stats_sub(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] -= src->duration_hist[b];

	dst->errors -= src->errors;
	dst->unmatched_exits -= src->unmatched_exits;
	dst->start_failures -= src->start_failures;
	dst->slow_events_dropped -= src->slow_events_dropped;
	dst->ctx_switches -= src->ctx_switches;
	dst->voluntary_ctx_switches -= src->voluntary_ctx_switches;
	dst->involuntary_ctx_switches -= src->involuntary_ctx_switches;
	dst->cpu_migrations -= src->cpu_migrations;
	dst->thread_events_dropped -= src->thread_events_dropped;
}

/* Resident memory of a process now, from /proc/PID/statm; -1 if gone. */
static long long read_rss_bytes(__u32 tgid)
{
	unsigned long long size, resident;
	char path[64];
	FILE *f;
	int n;

	snprintf(path, sizeof(path), "/proc/%u/statm", tgid);
	f = fopen(path, "r");
	if (!f)
		return -1;
	n = fscanf(f, "%llu %llu", &size, &resident);
	fclose(f);
	if (n != 2)
		return -1;
	return (long long)(resident * (unsigned long long)sysconf(_SC_PAGESIZE));
}

/* Ring buffer callback: print a thread_start / thread_exit line. */
static int on_thread_event(void *ctx, void *data, size_t size)
{
	const struct thread_event *e = data;
	const struct proc *p;

	(void)ctx;
	if (size < sizeof(*e))
		return 0;

	p = find_proc(e->tgid);
	if (!p && e->process_boundary) {
		/* A child created by fork since the last sample (-t). */
		sync_targets(targets_map);
		p = find_proc(e->tgid);
	}

	printf("{\"timestamp\":%lld,\"event\":\"%s\",\"pid\":%u,\"tid\":%u",
	       (long long)time(NULL),
	       e->type == THREAD_START ? "thread_start" : "thread_exit",
	       e->tgid, e->tid);
	if (p && p->role[0])
		printf(",\"role\":\"%s\"", p->role);
	printf(",\"comm\":");
	print_json_str(e->comm);
	if (e->type == THREAD_START)
		printf(",\"parent_tid\":%u,\"new_process\":%s", e->parent_tid,
		       e->process_boundary ? "true" : "false");
	else
		printf(",\"exit_code\":%d,\"last_thread\":%s", e->exit_code,
		       e->process_boundary ? "true" : "false");
	printf("}\n");
	fflush(stdout);
	return 0;
}

/* Sum the per-CPU stats of one process; all zero if it made no syscall. */
static int read_totals(const struct bpf_map *map, __u32 tgid,
		       struct syscall_stats *percpu, int ncpus,
		       struct syscall_stats *total)
{
	int cpu;
	int err;

	memset(total, 0, sizeof(*total));

	err = bpf_map__lookup_elem(map, &tgid, sizeof(tgid), percpu,
				   sizeof(*percpu) * ncpus, 0);
	if (err == -ENOENT)
		return 0;
	if (err)
		return err;

	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, &percpu[cpu]);

	return 0;
}

/*
 * Per-syscall breakdown: walk every (process, syscall) slot once, sum its
 * per-CPU counters and store the totals in the process's cur_id.
 */
static int read_by_id(const struct bpf_map *map,
		      struct syscall_id_stats *percpu, int ncpus)
{
	struct syscall_id_key key, next, *prev_key = NULL;
	struct syscall_id_stats *cur;
	struct proc *p;
	int i, cpu, err;

	for (i = 0; i < nprocs; i++)
		memset(procs[i].cur_id, 0,
		       MAX_SYSCALLS * sizeof(*procs[i].cur_id));

	while (!bpf_map__get_next_key(map, prev_key, &next, sizeof(next))) {
		key = next;
		prev_key = &key;

		p = find_proc(key.tgid);
		if (!p || key.id >= MAX_SYSCALLS)
			continue;

		err = bpf_map__lookup_elem(map, &key, sizeof(key), percpu,
					   sizeof(*percpu) * ncpus, 0);
		if (err == -ENOENT)
			continue;
		if (err)
			return err;

		cur = &p->cur_id[key.id];
		for (cpu = 0; cpu < ncpus; cpu++) {
			cur->count += percpu[cpu].count;
			cur->errors += percpu[cpu].errors;
			cur->total_ns += percpu[cpu].total_ns;
		}
	}
	return 0;
}

/*
 * Only syscalls that can still enter some process's top N are sent by the
 * kernel: the floor is the lowest N-th slowest duration over all processes,
 * or -T while any process has fewer than N.
 */
static void update_report_floor(void)
{
	__u64 floor = ~0ULL;
	int i, j;

	if (!top_n) {
		*report_min_ns = ~0ULL;
		return;
	}

	for (i = 0; i < nprocs; i++) {
		const struct proc *p = &procs[i];
		__u64 min;

		if (p->ntop < top_n) {
			floor = min_slow_ns;
			break;
		}
		min = p->top[0].e.duration_ns;
		for (j = 1; j < p->ntop; j++)
			if (p->top[j].e.duration_ns < min)
				min = p->top[j].e.duration_ns;
		if (min + 1 < floor)
			floor = min + 1;
	}
	if (floor < min_slow_ns)
		floor = min_slow_ns;
	*report_min_ns = floor;
}

/*
 * Symbolize the stack now, while the process is (almost always) still
 * alive: once it exits, /proc/PID/maps is gone and only raw addresses are
 * left. Without frame pointers the kernel's stack walk can run into
 * unrelated stack data, so stop at the first frame that cannot be a
 * user-space return address (0 ends the chain).
 */
static void resolve_stack(__u32 tgid, struct slow_call *c)
{
	int f, n = c->e.stack_size > 0 ? c->e.stack_size / 8 : 0;

	c->nframes = 0;
	for (f = 0; f < n && f < MAX_STACK_DEPTH; f++) {
		__u64 addr = c->e.stack[f];

		if (!addr || addr > MAX_USER_ADDR)
			break;
		symbolize(tgid, addr, f > 0, c->frames[f],
			  sizeof(c->frames[f]));
		c->nframes++;
	}
}

/* Ring buffer callback: keep the event if it is among its process's N slowest. */
static int on_slow_event(void *ctx, void *data, size_t size)
{
	const struct slow_event *e = data;
	struct slow_call *slot;
	int i, min_i = 0;
	struct proc *p;

	(void)ctx;
	if (size < sizeof(*e) || !top_n)
		return 0;

	p = find_proc(e->tgid);
	if (!p) {
		/* A child created by fork since the last sample (-t). */
		sync_targets(targets_map);
		p = find_proc(e->tgid);
		if (!p)
			return 0;
	}

	if (p->ntop < top_n) {
		slot = &p->top[p->ntop++];
	} else {
		for (i = 1; i < p->ntop; i++)
			if (p->top[i].e.duration_ns <
			    p->top[min_i].e.duration_ns)
				min_i = i;
		if (e->duration_ns <= p->top[min_i].e.duration_ns)
			return 0;
		slot = &p->top[min_i];
	}
	slot->e = *e;
	resolve_stack(p->tgid, slot);

	update_report_floor();
	return 0;
}

static int cmp_slow_desc(const void *a, const void *b)
{
	const struct slow_event *x = &((const struct slow_call *)a)->e;
	const struct slow_event *y = &((const struct slow_call *)b)->e;

	return x->duration_ns < y->duration_ns	 ? 1
	       : x->duration_ns > y->duration_ns ? -1
						 : 0;
}

static int cmp_id_count_desc(const void *a, const void *b, void *arg)
{
	const struct syscall_id_stats *s = arg;
	__u32 x = *(const __u32 *)a, y = *(const __u32 *)b;

	if (s[x].count != s[y].count)
		return s[x].count < s[y].count ? 1 : -1;
	return x < y ? -1 : x > y;
}

/* Print the per-syscall deltas of the interval and remember the totals. */
static void print_by_id(struct proc *p)
{
	static struct syscall_id_stats delta[MAX_SYSCALLS];
	static __u32 ids[MAX_SYSCALLS];
	char buf[32];
	int i, n = 0;
	__u32 id;

	for (id = 0; id < MAX_SYSCALLS; id++) {
		delta[id].count = p->cur_id[id].count - p->prev_id[id].count;
		delta[id].errors = p->cur_id[id].errors - p->prev_id[id].errors;
		delta[id].total_ns =
			p->cur_id[id].total_ns - p->prev_id[id].total_ns;
		if (delta[id].count)
			ids[n++] = id;
	}
	memcpy(p->prev_id, p->cur_id, MAX_SYSCALLS * sizeof(*p->cur_id));
	qsort_r(ids, n, sizeof(ids[0]), cmp_id_count_desc, delta);

	printf(",\"syscalls\":[");
	for (i = 0; i < n; i++) {
		const struct syscall_id_stats *s = &delta[ids[i]];

		printf("%s{\"name\":\"%s\",\"count\":%llu,\"errors\":%llu",
		       i ? "," : "", syscall_name(ids[i], buf, sizeof(buf)),
		       (unsigned long long)s->count,
		       (unsigned long long)s->errors);
		printf(",\"total_us\":%.1f,\"avg_us\":%.2f}", s->total_ns / 1e3,
		       s->total_ns / 1e3 / s->count);
	}
	printf("]");
}

static void print_slowest(struct proc *p)
{
	int i, f;

	qsort(p->top, p->ntop, sizeof(p->top[0]), cmp_slow_desc);

	printf(",\"slowest\":[");
	for (i = 0; i < p->ntop; i++) {
		const struct slow_call *c = &p->top[i];
		const struct slow_event *e = &c->e;
		char name[32];

		printf("%s{\"syscall\":\"%s\",\"tid\":%u,\"comm\":",
		       i ? "," : "",
		       syscall_name(e->syscall_id, name, sizeof(name)), e->tid);
		print_json_str(e->comm);
		printf(",\"duration_us\":%.1f,\"ret\":%lld",
		       e->duration_ns / 1e3, (long long)e->ret);
		if (e->stack_size < 0)
			printf(",\"stack_error\":%d", e->stack_size);

		printf(",\"stack\":[");
		for (f = 0; f < c->nframes; f++) {
			if (f)
				putchar(',');
			print_json_str(c->frames[f]);
		}
		printf("]}");
	}
	printf("]");
	p->ntop = 0;
}

static void print_sample(long long ts, struct proc *p,
			 const struct syscall_stats *s)
{
	unsigned long long calls = 0;
	long long rss;
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];

	printf("{\"timestamp\":%lld,\"pid\":%u", ts, p->tgid);
	if (p->role[0])
		printf(",\"role\":\"%s\"", p->role);
	if (p->info.parent_tgid)
		printf(",\"ppid\":%u,\"root\":%u", p->info.parent_tgid,
		       p->info.root_tgid);
	printf(",\"syscall_count\":%llu", calls);
	printf(",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	printf(",\"unmatched_exits\":%llu",
	       (unsigned long long)s->unmatched_exits);
	printf(",\"start_failures\":%llu",
	       (unsigned long long)s->start_failures);
	printf(",\"syscall_duration_histogram\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		printf("%s%llu", b ? "," : "",
		       (unsigned long long)s->duration_hist[b]);
	printf("]");
	printf(",\"context_switches\":%llu,\"voluntary_context_switches\":%llu"
	       ",\"involuntary_context_switches\":%llu,\"cpu_migrations\":%llu",
	       (unsigned long long)s->ctx_switches,
	       (unsigned long long)s->voluntary_ctx_switches,
	       (unsigned long long)s->involuntary_ctx_switches,
	       (unsigned long long)s->cpu_migrations);
	rss = p->info.exited ? -1 : read_rss_bytes(p->tgid);
	if (rss >= 0)
		printf(",\"rss_bytes\":%lld", rss);
	if (s->thread_events_dropped)
		printf(",\"thread_events_dropped\":%llu",
		       (unsigned long long)s->thread_events_dropped);
	print_by_id(p);
	if (top_n) {
		printf(",\"slow_events_dropped\":%llu",
		       (unsigned long long)s->slow_events_dropped);
		print_slowest(p);
	}
	if (p->info.exited)
		printf(",\"exited\":true");
	printf("}\n");
}

/* Drop an exited process from every map. */
static void forget_proc(struct observer_bpf *skel, const struct proc *p)
{
	struct syscall_id_key key = {.tgid = p->tgid};

	for (key.id = 0; key.id < MAX_SYSCALLS; key.id++)
		if (p->cur_id[key.id].count)
			bpf_map__delete_elem(skel->maps.syscall_stats_by_id,
					     &key, sizeof(key), 0);
	bpf_map__delete_elem(skel->maps.stats, &p->tgid, sizeof(p->tgid), 0);
	bpf_map__delete_elem(skel->maps.targets, &p->tgid, sizeof(p->tgid), 0);
}

/*
 * Print one line per observed process for the last interval. Processes that
 * exited are reported one last time and then forgotten.
 */
static int sample(struct observer_bpf *skel, struct syscall_stats *percpu,
		  struct syscall_id_stats *percpu_id, int ncpus)
{
	long long ts = (long long)time(NULL);
	struct syscall_stats cur, delta;
	int i, kept = 0;
	int err;

	sync_targets(skel->maps.targets);

	err = read_by_id(skel->maps.syscall_stats_by_id, percpu_id, ncpus);
	if (err)
		return err;

	for (i = 0; i < nprocs; i++) {
		struct proc *p = &procs[i];

		err = read_totals(skel->maps.stats, p->tgid, percpu, ncpus,
				  &cur);
		if (err)
			return err;

		delta = cur;
		stats_sub(&delta, &p->prev);
		p->prev = cur;
		print_sample(ts, p, &delta);

		if (p->info.exited) {
			forget_proc(skel, p);
			free_proc(p);
			continue;
		}
		procs[kept++] = *p;
	}
	nprocs = kept;
	fflush(stdout);

	symbolize_flush_maps();
	update_report_floor();
	return 0;
}

static long long now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * NSEC_PER_SEC + ts.tv_nsec;
}

int main(int argc, char **argv)
{
	static const struct option long_opts[] = {
		{"tree", no_argument, NULL, 't'},
		{"help", no_argument, NULL, 'h'},
		{0},
	};
	struct syscall_id_stats *percpu_id = NULL;
	struct syscall_stats *percpu = NULL;
	struct observer_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	struct target_info info;
	long long next, left;
	int *pidfds = NULL;
	int ntargets = 0;
	bool tree = false;
	int ret = 1;
	int ncpus;
	long val;
	int opt;
	int err;
	int i;

	while ((opt = getopt_long(argc, argv, "tn:T:h", long_opts, NULL)) !=
	       -1) {
		switch (opt) {
		case 't':
			tree = true;
			break;
		case 'n':
			if (parse_long(optarg, 0, MAX_TOP_N, &val)) {
				usage(argv[0]);
				return 1;
			}
			top_n = (int)val;
			break;
		case 'T':
			if (parse_long(optarg, 0, LONG_MAX / NSEC_PER_USEC,
				       &val)) {
				usage(argv[0]);
				return 1;
			}
			min_slow_ns = (__u64)val * NSEC_PER_USEC;
			break;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 1;
		}
	}
	if (optind >= argc) {
		usage(argv[0]);
		return 1;
	}

	pidfds = calloc(argc - optind, sizeof(*pidfds));
	if (!pidfds) {
		perror("calloc");
		return 1;
	}

	/*
	 * Validate every target before touching the kernel, and hold a pidfd
	 * on each to tell later whether it exited before we attached.
	 */
	for (i = optind; i < argc; i++) {
		char role[MAX_ROLE_LEN];
		pid_t pid;

		if (parse_target(argv[i], &pid, role)) {
			fprintf(stderr, "Invalid target '%s'\n", argv[i]);
			usage(argv[0]);
			goto out;
		}
		pidfds[ntargets] = open_target(pid);
		if (pidfds[ntargets] < 0)
			goto out;
		ntargets++;
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		goto out;
	}

	percpu = calloc(ncpus, sizeof(*percpu));
	percpu_id = calloc(ncpus, sizeof(*percpu_id));
	if (!percpu || !percpu_id) {
		perror("calloc");
		goto out;
	}

	skel = observer_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF object\n");
		goto out;
	}
	/* The fork hook always runs: it also reports new threads. */
	skel->rodata->follow_children = tree;

	err = observer_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load BPF programs: %s\n",
			strerror(-err));
		goto out;
	}
	targets_map = skel->maps.targets;
	report_min_ns = &skel->data->report_min_ns;

	/* Register the targets before attaching, so no syscall is missed. */
	for (i = optind; i < argc; i++) {
		char role[MAX_ROLE_LEN];
		pid_t pid;

		parse_target(argv[i], &pid, role); /* validated above */
		err = observe(skel->maps.targets, pid, pid, 0,
			      role[0] ? role : NULL);
		if (err) {
			fprintf(stderr, "Cannot observe PID %d: %s\n", pid,
				strerror(-err));
			goto out;
		}
		if (tree)
			observe_descendants(skel->maps.targets, pid, pid,
					    role[0] ? role : NULL);
	}
	update_report_floor();

	rb = ring_buffer__new(bpf_map__fd(skel->maps.slow_events),
			      on_slow_event, NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "Failed to create ring buffer: %s\n",
			strerror(-err));
		goto out;
	}
	err = ring_buffer__add(rb, bpf_map__fd(skel->maps.thread_events),
			       on_thread_event, NULL);
	if (err) {
		fprintf(stderr, "Failed to add thread ring buffer: %s\n",
			strerror(-err));
		goto out;
	}

	err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	/*
	 * A target that exited before the programs were attached was never
	 * marked as exited by the kernel side and would be reported as idle
	 * forever. Once attached, sched_process_exit runs before the pidfd
	 * becomes readable, so an exited target with exited == 0 was missed.
	 */
	for (i = 0; i < ntargets; i++) {
		char role[MAX_ROLE_LEN];
		pid_t pid;

		parse_target(argv[optind + i], &pid, role);
		if (!target_exited(pidfds[i]))
			continue;
		if (!bpf_map__lookup_elem(skel->maps.targets, &pid, sizeof(pid),
					  &info, sizeof(info), 0) &&
		    info.exited)
			continue;
		fprintf(stderr,
			"PID %d exited before the observer attached; "
			"nothing was observed\n",
			pid);
		goto out;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "Watching %d process(es)%s; Ctrl-C to stop.\n", nprocs,
		tree ? " and their descendants" : "");

	next = now_ns() + SAMPLE_INTERVAL_SEC * NSEC_PER_SEC;
	while (!stopping && nprocs > 0) {
		/* Collect slow syscalls until the end of the interval. */
		left = next - now_ns();
		if (left > 0) {
			err = ring_buffer__poll(
				rb, (int)((left + 999999) / 1000000));
			if (err < 0 && err != -EINTR) {
				fprintf(stderr, "Ring buffer error: %s\n",
					strerror(-err));
				goto out;
			}
			continue; /* on Ctrl-C, don't emit a partial interval */
		}
		next += SAMPLE_INTERVAL_SEC * NSEC_PER_SEC;
		ring_buffer__consume(rb);

		err = sample(skel, percpu, percpu_id, ncpus);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}
	}
	if (!stopping)
		fprintf(stderr, "All observed processes exited.\n");
	ret = 0;

out:
	ring_buffer__free(rb);
	observer_bpf__destroy(skel);
	for (i = 0; i < ntargets; i++)
		close(pidfds[i]);
	for (i = 0; i < nprocs; i++)
		free_proc(&procs[i]);
	free(pidfds);
	free(percpu_id);
	free(percpu);
	return ret;
}
