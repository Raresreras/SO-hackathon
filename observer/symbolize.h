/* Turn user-space addresses into "function+0xoff (module)" strings. */
#ifndef SYMBOLIZE_H
#define SYMBOLIZE_H

#include <stddef.h>
#include <sys/types.h>
#include <linux/types.h>

/*
 * Describe addr in the address space of pid. Set is_return for return
 * addresses (every frame but the innermost), which point after the call.
 * Falls back to "module+0xoff" or "0xaddr" when no symbol is found.
 */
void symbolize(pid_t pid, __u64 addr, int is_return, char *buf, size_t len);

/* Forget the cached memory maps; call once per sampling interval. */
void symbolize_flush_maps(void);

#endif /* SYMBOLIZE_H */
