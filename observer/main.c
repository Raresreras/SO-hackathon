#define _GNU_SOURCE /* qsort_r */
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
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

#define DEFAULT_TOP_N 5
#define MAX_TOP_N 64
#define DEFAULT_MIN_SLOW_US 10

static volatile sig_atomic_t stopping;

/* Slowest syscalls of the current interval, unordered. */
static struct slow_event top[MAX_TOP_N];
static int ntop;
static int top_n = DEFAULT_TOP_N;
static __u64 min_slow_ns = DEFAULT_MIN_SLOW_US * NSEC_PER_USEC;
static volatile __u64 *report_min_ns;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-n N] [-T USEC] PID\n"
		"  -n N     report the N slowest syscalls of each interval, "
		"with\n"
		"           their user-space stack (default %d, max %d, "
		"0 = off)\n"
		"  -T USEC  only consider syscalls of at least USEC us for "
		"the\n"
		"           slowest list (default %d)\n",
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

static int parse_pid(const char *str, pid_t *pid)
{
	long val;

	if (parse_long(str, 1, INT_MAX, &val))
		return -1;

	*pid = (pid_t)val;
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
}

static int read_totals(const struct bpf_map *map, struct syscall_stats *percpu,
		       int ncpus, struct syscall_stats *total)
{
	__u32 zero = 0;
	int cpu;
	int err;

	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu,
				   sizeof(*percpu) * ncpus, 0);
	if (err)
		return err;

	memset(total, 0, sizeof(*total));
	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, &percpu[cpu]);

	return 0;
}

/*
 * Per-syscall breakdown: sum each syscall's per-CPU counters and turn the
 * totals into per-interval deltas (written to delta, prev is updated).
 */
static int read_by_id(const struct bpf_map *map,
		      struct syscall_id_stats *percpu, int ncpus,
		      struct syscall_id_stats *prev,
		      struct syscall_id_stats *delta)
{
	struct syscall_id_stats cur;
	__u32 id;
	int cpu;
	int err;

	for (id = 0; id < MAX_SYSCALLS; id++) {
		err = bpf_map__lookup_elem(map, &id, sizeof(id), percpu,
					   sizeof(*percpu) * ncpus, 0);
		if (err)
			return err;

		memset(&cur, 0, sizeof(cur));
		for (cpu = 0; cpu < ncpus; cpu++) {
			cur.count += percpu[cpu].count;
			cur.errors += percpu[cpu].errors;
			cur.total_ns += percpu[cpu].total_ns;
		}

		delta[id].count = cur.count - prev[id].count;
		delta[id].errors = cur.errors - prev[id].errors;
		delta[id].total_ns = cur.total_ns - prev[id].total_ns;
		prev[id] = cur;
	}
	return 0;
}

/* Only syscalls that can still enter the top N are sent by the kernel. */
static void update_report_floor(void)
{
	__u64 floor = min_slow_ns;
	int i;

	if (!top_n) {
		*report_min_ns = ~0ULL;
		return;
	}

	if (ntop == top_n) {
		__u64 min = top[0].duration_ns;

		for (i = 1; i < ntop; i++)
			if (top[i].duration_ns < min)
				min = top[i].duration_ns;
		if (min + 1 > floor)
			floor = min + 1;
	}
	*report_min_ns = floor;
}

/* Ring buffer callback: keep the event if it is among the N slowest. */
static int on_slow_event(void *ctx, void *data, size_t size)
{
	const struct slow_event *e = data;
	int i, min_i = 0;

	(void)ctx;
	if (size < sizeof(*e) || !top_n)
		return 0;

	if (ntop < top_n) {
		top[ntop++] = *e;
	} else {
		for (i = 1; i < ntop; i++)
			if (top[i].duration_ns < top[min_i].duration_ns)
				min_i = i;
		if (e->duration_ns <= top[min_i].duration_ns)
			return 0;
		top[min_i] = *e;
	}

	update_report_floor();
	return 0;
}

static int cmp_slow_desc(const void *a, const void *b)
{
	const struct slow_event *x = a, *y = b;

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

static void print_by_id(const struct syscall_id_stats *delta)
{
	static __u32 ids[MAX_SYSCALLS];
	char buf[32];
	int i, n = 0;
	__u32 id;

	for (id = 0; id < MAX_SYSCALLS; id++)
		if (delta[id].count)
			ids[n++] = id;
	qsort_r(ids, n, sizeof(ids[0]), cmp_id_count_desc, (void *)delta);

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

static void print_slowest(pid_t pid)
{
	char buf[512];
	int i, f, nframes;

	qsort(top, ntop, sizeof(top[0]), cmp_slow_desc);

	printf(",\"slowest\":[");
	for (i = 0; i < ntop; i++) {
		const struct slow_event *e = &top[i];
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
		nframes = e->stack_size > 0 ? e->stack_size / 8 : 0;
		for (f = 0; f < nframes && f < MAX_STACK_DEPTH; f++) {
			symbolize(pid, e->stack[f], f > 0, buf, sizeof(buf));
			if (f)
				putchar(',');
			print_json_str(buf);
		}
		printf("]}");
	}
	printf("]");

	ntop = 0;
	symbolize_flush_maps();
	update_report_floor();
}

static void print_sample(pid_t pid, const struct syscall_stats *s,
			 const struct syscall_id_stats *by_id)
{
	unsigned long long calls = 0;
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];

	printf("{\"timestamp\":%lld,\"pid\":%d", (long long)time(NULL), pid);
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
	print_by_id(by_id);
	if (top_n) {
		printf(",\"slow_events_dropped\":%llu",
		       (unsigned long long)s->slow_events_dropped);
		print_slowest(pid);
	}
	printf("}\n");
	fflush(stdout);
}

/*
 * A pidfd refers to this exact process (it cannot be fooled by PID reuse)
 * and becomes readable once every thread of the process has exited.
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

static int target_exited(int pidfd)
{
	struct pollfd p = {.fd = pidfd, .events = POLLIN};

	return poll(&p, 1, 0) > 0;
}

static long long now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * NSEC_PER_SEC + ts.tv_nsec;
}

int main(int argc, char **argv)
{
	static struct syscall_id_stats prev_id[MAX_SYSCALLS];
	static struct syscall_id_stats delta_id[MAX_SYSCALLS];
	struct syscall_stats prev = {0}, cur, delta;
	struct syscall_id_stats *percpu_id = NULL;
	struct syscall_stats *percpu = NULL;
	struct observer_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	struct pollfd pfds[2];
	long long next, left;
	int exited = 0;
	int pidfd = -1;
	int ret = 1;
	int ncpus;
	long val;
	pid_t pid;
	int opt;
	int err;

	while ((opt = getopt(argc, argv, "n:T:h")) != -1) {
		switch (opt) {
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
	if (optind != argc - 1 || parse_pid(argv[optind], &pid)) {
		usage(argv[0]);
		return 1;
	}

	pidfd = open_target(pid);
	if (pidfd < 0)
		return 1;

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		return 1;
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
	skel->rodata->target_tgid = pid;

	err = observer_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	report_min_ns = &skel->data->report_min_ns;
	update_report_floor();

	rb = ring_buffer__new(bpf_map__fd(skel->maps.slow_events),
			      on_slow_event, NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "Failed to create ring buffer: %s\n",
			strerror(-err));
		goto out;
	}

	err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	/* Whatever it did before this point was not seen. */
	if (target_exited(pidfd)) {
		fprintf(stderr,
			"PID %d exited before the observer attached; "
			"nothing was observed\n",
			pid);
		goto out;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", pid);

	pfds[0] = (struct pollfd){.fd = ring_buffer__epoll_fd(rb),
				  .events = POLLIN};
	pfds[1] = (struct pollfd){.fd = pidfd, .events = POLLIN};

	next = now_ns() + SAMPLE_INTERVAL_SEC * NSEC_PER_SEC;
	while (!stopping && !exited) {
		/*
		 * Collect slow syscalls until the end of the interval, or
		 * until the target exits: then report the partial interval
		 * and stop.
		 */
		left = next - now_ns();
		if (left > 0) {
			if (poll(pfds, 2, (int)((left + 999999) / 1000000)) <
			    0) {
				if (errno == EINTR)
					continue;
				perror("poll");
				goto out;
			}
			if (pfds[0].revents) {
				err = ring_buffer__consume(rb);
				if (err < 0) {
					fprintf(stderr,
						"Ring buffer error: %s\n",
						strerror(-err));
					goto out;
				}
			}
			if (!pfds[1].revents)
				continue;
			exited = 1;
		} else {
			next += SAMPLE_INTERVAL_SEC * NSEC_PER_SEC;
		}
		ring_buffer__consume(rb);

		err = read_totals(skel->maps.stats, percpu, ncpus, &cur);
		if (!err)
			err = read_by_id(skel->maps.syscall_stats_by_id,
					 percpu_id, ncpus, prev_id, delta_id);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}
		delta = cur;
		stats_sub(&delta, &prev);
		prev = cur;
		print_sample(pid, &delta, delta_id);
	}
	if (exited)
		fprintf(stderr, "PID %d exited; stopping.\n", pid);
	ret = 0;

out:
	ring_buffer__free(rb);
	observer_bpf__destroy(skel);
	free(percpu_id);
	free(percpu);
	close(pidfd);
	return ret;
}
