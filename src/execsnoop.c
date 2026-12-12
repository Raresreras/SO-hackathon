// User side: load the BPF object, attach it, and print exec events.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include "execsnoop.h"

#ifndef BPF_OBJ
#define BPF_OBJ "execsnoop.bpf.o"
#endif

static volatile sig_atomic_t stop;

static void on_sigint(int sig) { (void)sig; stop = 1; }

static int handle_event(void *ctx, void *data, size_t len)
{
	(void)ctx; (void)len;
	const struct event *e = data;
	char ts[16];
	time_t t = time(NULL);

	strftime(ts, sizeof(ts), "%H:%M:%S", localtime(&t));
	printf("%-8s %-7u %-6u %-16s %s\n", ts, e->pid, e->uid, e->comm, e->filename);
	return 0;
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : BPF_OBJ;
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct bpf_link *link = NULL;
	struct ring_buffer *rb = NULL;
	int err;

	obj = bpf_object__open_file(path, NULL);
	if (!obj) {
		fprintf(stderr, "failed to open %s: %s\n", path, strerror(errno));
		return 1;
	}

	err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "failed to load BPF object (are you root?): %d\n", err);
		goto out;
	}

	prog = bpf_object__find_program_by_name(obj, "handle_execve");
	link = bpf_program__attach(prog);
	if (!link) {
		err = -errno;
		fprintf(stderr, "failed to attach: %s\n", strerror(errno));
		goto out;
	}

	rb = ring_buffer__new(bpf_object__find_map_fd_by_name(obj, "events"),
			      handle_event, NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "failed to create ring buffer\n");
		goto out;
	}

	signal(SIGINT, on_sigint);
	signal(SIGTERM, on_sigint);

	printf("%-8s %-7s %-6s %-16s %s\n", "TIME", "PID", "UID", "COMM", "FILENAME");
	while (!stop) {
		err = ring_buffer__poll(rb, 100 /* ms */);
		if (err == -EINTR) { err = 0; break; }
		if (err < 0) { fprintf(stderr, "poll error: %d\n", err); break; }
	}

out:
	ring_buffer__free(rb);
	bpf_link__destroy(link);
	bpf_object__close(obj);
	return err < 0 ? 1 : 0;
}
