#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"

#define SAMPLE_INTERVAL_SEC 1
#define MAX_ROLE_LEN 32

/* One observed process, as tracked by user space. */
struct proc {
	__u32 tgid;
	struct target_info info;
	/* Label from the command line (e.g. "producer"), inherited by children. */
	char role[MAX_ROLE_LEN];
	/* Totals at the previous sample, to compute per-interval deltas. */
	struct syscall_stats prev;
};

static struct proc procs[MAX_TARGETS];
static int nprocs;

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-t] PID[:ROLE] [PID[:ROLE]...]\n"
		"  PID[:ROLE]  process to observe, with an optional label\n"
		"              (e.g. 1234:producer 1235:consumer)\n"
		"  -t, --tree  also observe every descendant of the given "
		"PIDs,\n"
		"              both existing ones and those created later\n",
		prog);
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

static struct proc *find_proc(__u32 tgid)
{
	int i;

	for (i = 0; i < nprocs; i++)
		if (procs[i].tgid == tgid)
			return &procs[i];
	return NULL;
}

static struct proc *add_proc(__u32 tgid, const struct target_info *info,
			     const char *role)
{
	struct proc *p;

	if (nprocs >= MAX_TARGETS)
		return NULL;

	p = &procs[nprocs++];
	memset(p, 0, sizeof(*p));
	p->tgid = tgid;
	p->info = *info;
	if (role)
		snprintf(p->role, sizeof(p->role), "%s", role);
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

	return add_proc(tgid, &info, role) ? 0 : -E2BIG;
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

static void print_sample(long long ts, const struct proc *p,
			 const struct syscall_stats *s)
{
	unsigned long long calls = 0;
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
	if (p->info.exited)
		printf(",\"exited\":true");
	printf("}\n");
}

/*
 * Print one line per observed process for the last interval. Processes that
 * exited are reported one last time and then forgotten.
 */
static int sample(struct observer_bpf *skel, struct syscall_stats *percpu,
		  int ncpus)
{
	long long ts = (long long)time(NULL);
	struct syscall_stats cur, delta;
	int i, kept = 0;
	int err;

	sync_targets(skel->maps.targets);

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
			bpf_map__delete_elem(skel->maps.stats, &p->tgid,
					     sizeof(p->tgid), 0);
			bpf_map__delete_elem(skel->maps.targets, &p->tgid,
					     sizeof(p->tgid), 0);
			continue;
		}
		procs[kept++] = *p;
	}
	nprocs = kept;
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	static const struct option long_opts[] = {
		{"tree", no_argument, NULL, 't'},
		{"help", no_argument, NULL, 'h'},
		{0},
	};
	struct syscall_stats *percpu = NULL;
	struct observer_bpf *skel = NULL;
	bool tree = false;
	int ret = 1;
	int ncpus;
	int opt;
	int err;
	int i;

	while ((opt = getopt_long(argc, argv, "th", long_opts, NULL)) != -1) {
		switch (opt) {
		case 't':
			tree = true;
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

	/* Validate every target before touching the kernel. */
	for (i = optind; i < argc; i++) {
		char role[MAX_ROLE_LEN];
		pid_t pid;

		if (parse_target(argv[i], &pid, role)) {
			fprintf(stderr, "Invalid target '%s'\n", argv[i]);
			usage(argv[0]);
			return 1;
		}
		if (kill(pid, 0) && errno == ESRCH) {
			fprintf(stderr, "No such process: %d\n", pid);
			return 1;
		}
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		return 1;
	}

	percpu = calloc(ncpus, sizeof(*percpu));
	if (!percpu) {
		perror("calloc");
		goto out;
	}

	skel = observer_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF object\n");
		goto out;
	}
	skel->rodata->follow_children = tree;
	/* Without -t the fork hook has nothing to do. */
	bpf_program__set_autoload(skel->progs.on_fork, tree);

	err = observer_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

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

	err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "Watching %d process(es)%s; Ctrl-C to stop.\n", nprocs,
		tree ? " and their descendants" : "");

	while (!stopping && nprocs > 0) {
		sleep(SAMPLE_INTERVAL_SEC);
		if (stopping)
			break; /* don't emit a partial interval */

		err = sample(skel, percpu, ncpus);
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
	observer_bpf__destroy(skel);
	free(percpu);
	return ret;
}
