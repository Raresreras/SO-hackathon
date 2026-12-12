// SPDX-License-Identifier: GPL-2.0
// Kernel side: trace every execve() and push an event to user space.
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include "execsnoop.h"
#include "defines.h"

// tracepoint context struct
/* Layout of /sys/kernel/tracing/events/syscalls/sys_enter_execve/format */
struct execve_args {
	__u64 common;          // common_type, flags, preempt_count, pid
	__s64 syscall_nr;
	const char *filename;
	const char *const *argv;
	const char *const *envp;
};

// ring buffer queue with map
// libbpf specific implementation
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, MAP_SIZE * 1024);
} events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_execve")

int handle_execve(struct execve_args *ctx)
{
	struct event *e;

	// reserves space in the ringbuffer
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	// gets the pid of the process calling exec
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	e->pid = pid_tgid >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid(); // uid
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_probe_read_user_str(e->filename, sizeof(e->filename), ctx->filename);

	bpf_ringbuf_submit(e, 0); // marks event ready, gets passed to user space
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
