// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2026 The AgentLoupe Authors
 *
 * /proc and ELF helpers for the collector: locating TLS libraries, walking a
 * process tree, and finding statically linked BoringSSL entry points.
 */
#ifndef __AGENTLOUPE_PROC_UTIL_H
#define __AGENTLOUPE_PROC_UTIL_H

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* A set of files identified by (device, inode), so one library reached
 * through several mount namespaces is attached only once. */
#define FILE_SET_MAX 64

struct file_set {
	int count;
	dev_t dev[FILE_SET_MAX];
	ino_t ino[FILE_SET_MAX];
	char path[FILE_SET_MAX][PATH_MAX];
};

static bool file_set_add(struct file_set *set, const char *path)
{
	struct stat st;

	if (set->count >= FILE_SET_MAX || stat(path, &st) != 0 || !S_ISREG(st.st_mode))
		return false;
	for (int i = 0; i < set->count; i++) {
		if (set->dev[i] == st.st_dev && set->ino[i] == st.st_ino)
			return false;
	}
	set->dev[set->count] = st.st_dev;
	set->ino[set->count] = st.st_ino;
	snprintf(set->path[set->count], PATH_MAX, "%s", path);
	set->count++;
	return true;
}

static bool is_pid_name(const char *name)
{
	if (!*name)
		return false;
	for (const char *p = name; *p; p++) {
		if (!isdigit((unsigned char)*p))
			return false;
	}
	return true;
}

/* Does the final path component start with `prefix` (e.g. "libssl.so")? */
static bool basename_has_prefix(const char *path, const char *prefix)
{
	const char *base = strrchr(path, '/');

	base = base ? base + 1 : path;
	return strncmp(base, prefix, strlen(prefix)) == 0;
}

/* Find the system TLS library through the dynamic linker cache, falling back
 * to the usual multiarch locations. */
static bool find_system_library(const char *prefix, char *out, size_t out_len)
{
	static const char *const dirs[] = {
		"/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu",
		"/usr/lib64", "/lib64", "/usr/lib", "/lib",
	};
	static const char *const versions[] = { ".3", ".1.1", "" };
	char line[PATH_MAX + 128];
	FILE *cache = popen("ldconfig -p 2>/dev/null", "r");

	if (cache) {
		while (fgets(line, sizeof(line), cache)) {
			char *arrow = strstr(line, "=> ");
			char *name = line;

			while (*name == ' ' || *name == '\t')
				name++;
			if (!arrow || strncmp(name, prefix, strlen(prefix)) != 0)
				continue;
			if (!strstr(line, "x86-64"))
				continue;
			arrow += 3;
			arrow[strcspn(arrow, "\n")] = '\0';
			if (access(arrow, R_OK) == 0) {
				snprintf(out, out_len, "%s", arrow);
				pclose(cache);
				return true;
			}
		}
		pclose(cache);
	}

	for (size_t d = 0; d < sizeof(dirs) / sizeof(dirs[0]); d++) {
		for (size_t v = 0; v < sizeof(versions) / sizeof(versions[0]); v++) {
			snprintf(out, out_len, "%s/%s%s", dirs[d], prefix, versions[v]);
			if (access(out, R_OK) == 0)
				return true;
		}
	}
	return false;
}

/* Find a library mapped by `pid`. The returned path goes through
 * /proc/<pid>/root when that resolves, so libraries inside another mount
 * namespace (containers) are reachable from the host. */
static bool find_mapped_library(pid_t pid, const char *prefix, char *out, size_t out_len)
{
	char maps_path[64];
	char line[PATH_MAX + 256];
	bool found = false;
	FILE *maps;

	snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
	maps = fopen(maps_path, "r");
	if (!maps)
		return false;
	while (!found && fgets(line, sizeof(line), maps)) {
		char *path = strchr(line, '/');

		if (!path)
			continue;
		path[strcspn(path, "\n")] = '\0';
		if (strstr(path, " (deleted)") || !basename_has_prefix(path, prefix))
			continue;
		snprintf(out, out_len, "/proc/%d/root%s", pid, path);
		if (access(out, R_OK) != 0)
			snprintf(out, out_len, "%s", path);
		found = true;
	}
	fclose(maps);
	return found;
}

/* Every distinct copy of a library mapped by any process (system-wide mode). */
static int collect_mapped_libraries(const char *prefix, struct file_set *set)
{
	char path[PATH_MAX];
	struct dirent *ent;
	DIR *proc = opendir("/proc");
	int added = 0;

	if (!proc)
		return 0;
	while ((ent = readdir(proc)) != NULL) {
		if (!is_pid_name(ent->d_name))
			continue;
		if (find_mapped_library(atoi(ent->d_name), prefix, path, sizeof(path)) &&
		    file_set_add(set, path))
			added++;
	}
	closedir(proc);
	return added;
}

static pid_t read_parent_pid(pid_t pid)
{
	char stat_path[64];
	char buf[1024];
	char *close_paren;
	int parent = -1;
	FILE *f;

	snprintf(stat_path, sizeof(stat_path), "/proc/%d/stat", pid);
	f = fopen(stat_path, "r");
	if (!f)
		return -1;
	if (fgets(buf, sizeof(buf), f)) {
		/* comm may contain spaces and parentheses; fields resume after the
		 * last ')'. Format: pid (comm) state ppid ... */
		close_paren = strrchr(buf, ')');
		if (close_paren && sscanf(close_paren + 1, " %*c %d", &parent) != 1)
			parent = -1;
	}
	fclose(f);
	return parent;
}

/* Call `visit` for every live descendant process of `root`. Repeats the /proc
 * walk until no new process is found, so deep trees need no parent map. */
typedef void (*pid_visit_fn)(pid_t pid, void *ctx);

static int visit_descendants(pid_t root, pid_visit_fn visit, void *ctx)
{
	enum { MAX_TREE = 4096 };
	static pid_t known[MAX_TREE];
	int count = 1;
	bool grew = true;

	known[0] = root;
	while (grew && count < MAX_TREE) {
		DIR *proc = opendir("/proc");
		struct dirent *ent;

		grew = false;
		if (!proc)
			break;
		while ((ent = readdir(proc)) != NULL && count < MAX_TREE) {
			pid_t pid, parent;
			bool seen = false, parent_known = false;

			if (!is_pid_name(ent->d_name))
				continue;
			pid = atoi(ent->d_name);
			parent = read_parent_pid(pid);
			for (int i = 0; i < count; i++) {
				seen |= known[i] == pid;
				parent_known |= known[i] == parent;
			}
			if (!seen && parent_known) {
				known[count++] = pid;
				visit(pid, ctx);
				grew = true;
			}
		}
		closedir(proc);
	}
	return count - 1;
}

/* ---- Statically linked BoringSSL (Claude Code / Bun) ----
 * Bun strips BoringSSL's symbols. The read and write entry points are found by
 * their function prologues: the read prologue is searched first, and the write
 * prologue is expected at a fixed distance after it in the builds observed so
 * far, or nearby when that distance changes. */

struct boringssl_entry_points {
	size_t read_off;
	size_t write_off;
};

static const unsigned char boringssl_read_prologue[] = {
	0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56, 0x53, 0x50,
	0x48, 0x83, 0xbf, 0x98, 0x00, 0x00, 0x00, 0x00, 0x74,
};
static const unsigned char boringssl_write_prologue[] = {
	0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55,
	0x41, 0x54, 0x53, 0x48, 0x83, 0xec, 0x18, 0x41, 0x89, 0xd7,
	0x49, 0x89, 0xf6, 0x48, 0x89, 0xfb,
};
#define BORINGSSL_WRITE_AFTER_READ 0xCA0
#define BORINGSSL_WRITE_WINDOW 0x10000

static const unsigned char *memmem_from(const unsigned char *hay, size_t hay_len,
					size_t from, const unsigned char *needle,
					size_t needle_len)
{
	if (from >= hay_len)
		return NULL;
	return (const unsigned char *)memmem(hay + from, hay_len - from, needle, needle_len);
}

static bool find_boringssl_entry_points(const char *path,
					struct boringssl_entry_points *out,
					bool verbose)
{
	const unsigned char *image, *hit;
	struct stat st;
	bool found = false;
	size_t size;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return false;
	if (fstat(fd, &st) != 0 || st.st_size <= 0) {
		close(fd);
		return false;
	}
	size = (size_t)st.st_size;
	image = (const unsigned char *)mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (image == MAP_FAILED)
		return false;

	/* Prefer a read prologue whose write prologue sits at the known distance;
	 * otherwise take the first read prologue with a write prologue nearby. */
	size_t fallback_read = 0, fallback_write = 0;
	for (hit = memmem_from(image, size, 0, boringssl_read_prologue,
			       sizeof(boringssl_read_prologue));
	     hit && !found;
	     hit = memmem_from(image, size, (size_t)(hit - image) + 1,
			       boringssl_read_prologue, sizeof(boringssl_read_prologue))) {
		size_t read_off = (size_t)(hit - image);
		size_t expect = read_off + BORINGSSL_WRITE_AFTER_READ;

		if (expect + sizeof(boringssl_write_prologue) <= size &&
		    memcmp(image + expect, boringssl_write_prologue,
			   sizeof(boringssl_write_prologue)) == 0) {
			out->read_off = read_off;
			out->write_off = expect;
			found = true;
		} else if (!fallback_read) {
			size_t window = size - read_off;
			const unsigned char *w;

			if (window > BORINGSSL_WRITE_WINDOW)
				window = BORINGSSL_WRITE_WINDOW;
			w = (const unsigned char *)memmem(image + read_off, window, boringssl_write_prologue,
				   sizeof(boringssl_write_prologue));
			if (w) {
				fallback_read = read_off;
				fallback_write = (size_t)(w - image);
			}
		}
	}
	if (!found && fallback_read) {
		out->read_off = fallback_read;
		out->write_off = fallback_write;
		found = true;
	}
	munmap((void *)image, size);
	if (found && verbose)
		fprintf(stderr, "BoringSSL entry points in %s: read=0x%zx write=0x%zx\n",
			path, out->read_off, out->write_off);
	return found;
}

#endif /* __AGENTLOUPE_PROC_UTIL_H */
