/*
 * Minimal user-space symbolizer for the stacks of slow syscalls.
 *
 * An address is mapped to a file with /proc/PID/maps (which file is mapped
 * where, not a metric), converted to a virtual address in that ELF file
 * through its PT_LOAD segments and looked up in its .symtab / .dynsym.
 */
#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "symbolize.h"

#define MAX_ELF_CACHE 64
#define MAX_PID_CACHE 64
#define MAX_SEGMENTS 16

struct sym {
	__u64 addr;
	__u64 size;
	char *name;
};

struct segment {
	__u64 offset;
	__u64 vaddr;
	__u64 filesz;
};

struct elf_file {
	char *path;
	int ok;
	struct segment segs[MAX_SEGMENTS];
	int nsegs;
	struct sym *syms;
	size_t nsyms;
};

struct mapping {
	__u64 start;
	__u64 end;
	__u64 offset;
	char *path;
};

struct pid_maps {
	pid_t pid;
	struct mapping *maps;
	size_t nmaps;
	/* Re-read once since the last flush, after an address was missing. */
	int reloaded;
};

static struct elf_file elf_cache[MAX_ELF_CACHE];
static int nelf;
static struct pid_maps pid_cache[MAX_PID_CACHE];
static int npid;

static int sym_cmp(const void *a, const void *b)
{
	const struct sym *x = a, *y = b;

	return x->addr < y->addr ? -1 : x->addr > y->addr;
}

static int in_bounds(size_t size, __u64 off, __u64 len)
{
	return off <= size && len <= size - off;
}

static void add_symbols(struct elf_file *ef, const char *base, size_t size,
			const Elf64_Shdr *sh, const Elf64_Shdr *strsh)
{
	const Elf64_Sym *syms = (const void *)(base + sh->sh_offset);
	const char *strs = base + strsh->sh_offset;
	size_t i, n = sh->sh_size / sizeof(Elf64_Sym);
	struct sym *grown;

	if (!in_bounds(size, sh->sh_offset, sh->sh_size) ||
	    !in_bounds(size, strsh->sh_offset, strsh->sh_size))
		return;

	grown = realloc(ef->syms, (ef->nsyms + n) * sizeof(*grown));
	if (!grown)
		return;
	ef->syms = grown;

	for (i = 0; i < n; i++) {
		const Elf64_Sym *s = &syms[i];

		if (ELF64_ST_TYPE(s->st_info) != STT_FUNC || !s->st_value ||
		    s->st_shndx == SHN_UNDEF || s->st_name >= strsh->sh_size)
			continue;
		/* Names must be NUL-terminated inside the string table. */
		if (!memchr(strs + s->st_name, '\0',
			    strsh->sh_size - s->st_name))
			continue;

		ef->syms[ef->nsyms].addr = s->st_value;
		ef->syms[ef->nsyms].size = s->st_size;
		ef->syms[ef->nsyms].name = strdup(strs + s->st_name);
		if (ef->syms[ef->nsyms].name)
			ef->nsyms++;
	}
}

static void parse_elf(struct elf_file *ef, const char *base, size_t size)
{
	const Elf64_Ehdr *eh = (const void *)base;
	const Elf64_Phdr *ph;
	const Elf64_Shdr *sh;
	int i;

	if (size < sizeof(*eh) || memcmp(eh->e_ident, ELFMAG, SELFMAG) ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64)
		return;

	if (eh->e_phentsize == sizeof(*ph) &&
	    in_bounds(size, eh->e_phoff, (__u64)eh->e_phnum * sizeof(*ph))) {
		ph = (const void *)(base + eh->e_phoff);
		for (i = 0; i < eh->e_phnum && ef->nsegs < MAX_SEGMENTS; i++) {
			if (ph[i].p_type != PT_LOAD)
				continue;
			ef->segs[ef->nsegs].offset = ph[i].p_offset;
			ef->segs[ef->nsegs].vaddr = ph[i].p_vaddr;
			ef->segs[ef->nsegs].filesz = ph[i].p_filesz;
			ef->nsegs++;
		}
	}

	if (eh->e_shentsize == sizeof(*sh) &&
	    in_bounds(size, eh->e_shoff, (__u64)eh->e_shnum * sizeof(*sh))) {
		sh = (const void *)(base + eh->e_shoff);
		for (i = 0; i < eh->e_shnum; i++) {
			if ((sh[i].sh_type != SHT_SYMTAB &&
			     sh[i].sh_type != SHT_DYNSYM) ||
			    sh[i].sh_link >= eh->e_shnum)
				continue;
			add_symbols(ef, base, size, &sh[i], &sh[sh[i].sh_link]);
		}
	}

	qsort(ef->syms, ef->nsyms, sizeof(*ef->syms), sym_cmp);
	ef->ok = 1;
}

/* Load (once) the ELF file mapped at path in the mount namespace of pid. */
static struct elf_file *get_elf(pid_t pid, const char *path)
{
	struct elf_file *ef;
	char full[4352];
	struct stat st;
	void *base;
	int fd, i;

	for (i = 0; i < nelf; i++)
		if (!strcmp(elf_cache[i].path, path))
			return &elf_cache[i];
	if (nelf >= MAX_ELF_CACHE)
		return NULL;

	ef = &elf_cache[nelf];
	memset(ef, 0, sizeof(*ef));
	ef->path = strdup(path);
	if (!ef->path)
		return NULL;
	nelf++;

	snprintf(full, sizeof(full), "/proc/%d/root%s", pid, path);
	fd = open(full, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return ef;
	if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0) {
		base = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
		if (base != MAP_FAILED) {
			parse_elf(ef, base, st.st_size);
			munmap(base, st.st_size);
		}
	}
	close(fd);
	return ef;
}

static void free_maps(struct pid_maps *pm)
{
	size_t j;

	for (j = 0; j < pm->nmaps; j++)
		free(pm->maps[j].path);
	free(pm->maps);
	pm->maps = NULL;
	pm->nmaps = 0;
}

/* (Re)load the file-backed mappings of pm->pid. */
static void read_maps(struct pid_maps *pm)
{
	char path[64], line[4352], name[4096];
	unsigned long long start, end, off;
	struct mapping *grown;
	FILE *f;

	free_maps(pm);

	snprintf(path, sizeof(path), "/proc/%d/maps", pm->pid);
	f = fopen(path, "r");
	if (!f)
		return;

	while (fgets(line, sizeof(line), f)) {
		name[0] = '\0';
		if (sscanf(line, "%llx-%llx %*s %llx %*s %*s %4095[^\n]",
			   &start, &end, &off, name) < 3)
			continue;
		if (name[0] != '/')
			continue; /* anonymous, [stack], [vdso], ... */

		grown = realloc(pm->maps, (pm->nmaps + 1) * sizeof(*grown));
		if (!grown)
			break;
		pm->maps = grown;
		pm->maps[pm->nmaps].start = start;
		pm->maps[pm->nmaps].end = end;
		pm->maps[pm->nmaps].offset = off;
		pm->maps[pm->nmaps].path = strdup(name);
		if (pm->maps[pm->nmaps].path)
			pm->nmaps++;
	}
	fclose(f);
}

static struct pid_maps *get_maps(pid_t pid)
{
	struct pid_maps *pm;
	int i;

	for (i = 0; i < npid; i++)
		if (pid_cache[i].pid == pid)
			return &pid_cache[i];
	if (npid >= MAX_PID_CACHE)
		return NULL;

	pm = &pid_cache[npid++];
	memset(pm, 0, sizeof(*pm));
	pm->pid = pid;
	read_maps(pm);
	return pm;
}

static const struct mapping *find_mapping(const struct pid_maps *pm, __u64 addr)
{
	size_t i;

	for (i = 0; pm && i < pm->nmaps; i++)
		if (addr >= pm->maps[i].start && addr < pm->maps[i].end)
			return &pm->maps[i];
	return NULL;
}

static const struct sym *find_sym(const struct elf_file *ef, __u64 vaddr)
{
	size_t lo = 0, hi = ef->nsyms;
	const struct sym *s;

	/* Last symbol starting at or before vaddr. */
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;

		if (ef->syms[mid].addr <= vaddr)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (!lo)
		return NULL;

	s = &ef->syms[lo - 1];
	if (s->size && vaddr >= s->addr + s->size)
		return NULL;
	return s;
}

void symbolize(pid_t pid, __u64 addr, int is_return, char *buf, size_t len)
{
	/* A return address may point just past the end of the function. */
	__u64 lookup = is_return && addr ? addr - 1 : addr;
	const struct mapping *m;
	const struct elf_file *ef;
	struct pid_maps *pm;
	const struct sym *s;
	const char *module;
	__u64 file_off, vaddr;
	size_t i;

	pm = get_maps(pid);
	m = find_mapping(pm, lookup);
	if (!m && pm && !pm->reloaded) {
		/* Maybe mapped (e.g. dlopen) since the maps were read. */
		pm->reloaded = 1;
		read_maps(pm);
		m = find_mapping(pm, lookup);
	}
	if (!m) {
		snprintf(buf, len, "0x%llx", (unsigned long long)addr);
		return;
	}

	module = strrchr(m->path, '/');
	module = module ? module + 1 : m->path;
	file_off = addr - m->start + m->offset;

	ef = get_elf(pid, m->path);
	if (!ef || !ef->ok) {
		snprintf(buf, len, "%s+0x%llx", module,
			 (unsigned long long)file_off);
		return;
	}

	vaddr = file_off;
	for (i = 0; i < (size_t)ef->nsegs; i++) {
		const struct segment *seg = &ef->segs[i];

		if (file_off >= seg->offset &&
		    file_off < seg->offset + seg->filesz) {
			vaddr = file_off - seg->offset + seg->vaddr;
			break;
		}
	}

	s = find_sym(ef, vaddr - (addr - lookup));
	if (s)
		snprintf(buf, len, "%s+0x%llx (%s)", s->name,
			 (unsigned long long)(vaddr - s->addr), module);
	else
		snprintf(buf, len, "%s+0x%llx", module,
			 (unsigned long long)file_off);
}

void symbolize_flush_maps(void)
{
	int i;

	for (i = 0; i < npid; i++)
		free_maps(&pid_cache[i]);
	npid = 0;
}
