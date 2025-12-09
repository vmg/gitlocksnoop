/*
 * Copyright (c) 1999-2020 Apple Inc. All rights reserved.
 * Copyright (c) 2025 Anysphere Inc. All rights reserved.
 *
 * @APPLE_LICENSE_HEADER_START@
 *
 * "Portions Copyright (c) 1999 Apple Computer, Inc.  All Rights
 * Reserved.  This file contains Original Code and/or Modifications of
 * Original Code as defined in and that are subject to the Apple Public
 * Source License Version 1.0 (the 'License').  You may not use this file
 * except in compliance with the License.  Please obtain a copy of the
 * License at http://www.apple.com/publicsource and read it before using
 * this file.
 *
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE OR NON-INFRINGEMENT.  Please see the
 * License for the specific language governing rights and limitations
 * under the License."
 *
 * @APPLE_LICENSE_HEADER_END@
 */

/*
 * Git index.lock OPEN syscall tracker
 *
 * Tracks all OPEN syscalls performed by processes named "git" for files
 * named "index.lock" and prints:
 * - Full path of the file
 * - PID of the git process
 * - Full command line of the git process
 * - Parent process information
 */

#include <stdlib.h>
#include <stdio.h>
#include <signal.h>
#include <strings.h>
#include <string.h>
#include <sys/param.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <errno.h>
#include <err.h>
#include <libproc.h>

#include "private_headers/System/sys/kdebug.h"
#include "private_headers/our_ktrace.h"

#define os_assert(_x) if (!(_x)) abort()

#define HASH_SIZE       1024
#define HASH_MASK       (HASH_SIZE - 1)

typedef struct th_info {
	struct th_info *next;
	uint64_t thread;
	int pid;
	int type;
	uint64_t arg1;
	uint64_t arg2;
	uint64_t vnodeid;
	char pathname[MAXPATHLEN];
	char cmdline[4096];
	char parent_name[MAXCOMLEN + 1];
	char parent_cmdline[4096];
	pid_t ppid;
	uint64_t stime;
} *th_info_t;

#define BSC_INDEX(type)	((type >> 2) & 0x3fff)

/* VFS_LOOKUP is defined in kdebug.h as FSDBG_CODE(DBG_FSRW,36) = 0x3010090 */

#define BSC_BASE     0x040C0000
#define BSC_open		0x040C0014
#define BSC_open_nocancel	0x040c0638
#define BSC_open_extended	0x040C0454
#define BSC_openat		0x040c073c
#define BSC_openat_nocancel	0x040c0740
#define BSC_guarded_open_np	0x040c06e4
#define BSC_open_dprotected_np	0x040C0360
#define BSC_guarded_open_dprotected_np	0x040c0790

#pragma mark global state

ktrace_session_t s;
dispatch_source_t sigwinch_source;

#pragma mark thread info hash table

th_info_t th_info_hash[HASH_SIZE];
th_info_t th_info_freelist;

static th_info_t
event_add(uint64_t thread, int type, int pid)
{
	th_info_t ti;
	int hashid;

	if ((ti = th_info_freelist))
		th_info_freelist = ti->next;
	else
		ti = malloc(sizeof(struct th_info));

	bzero(ti, sizeof(struct th_info));

	hashid = thread & HASH_MASK;

	ti->next = th_info_hash[hashid];
	th_info_hash[hashid] = ti;

	ti->thread = thread;
	ti->type = type;
	ti->pid = pid;

	return ti;
}

static th_info_t
event_find(uint64_t thread, int type)
{
	th_info_t ti;
	int hashid;

	hashid = thread & HASH_MASK;

	for (ti = th_info_hash[hashid]; ti; ti = ti->next) {
		if (ti->thread == thread) {
			if (type == ti->type || type == 0)
				return ti;
		}
	}

	return NULL;
}

static void
event_delete(th_info_t ti_to_delete)
{
	th_info_t ti;
	th_info_t ti_prev;
	int hashid;

	hashid = ti_to_delete->thread & HASH_MASK;

	if ((ti = th_info_hash[hashid])) {
		if (ti == ti_to_delete) {
			th_info_hash[hashid] = ti->next;
		} else {
			ti_prev = ti;
			for (ti = ti->next; ti; ti = ti->next) {
				if (ti == ti_to_delete) {
					ti_prev->next = ti->next;
					break;
				}
				ti_prev = ti;
			}
		}
		if (ti) {
			ti->next = th_info_freelist;
			th_info_freelist = ti;
		}
	}
}

static void
event_delete_all(void)
{
	th_info_t ti, ti_next;
	int i;

	for (i = 0; i < HASH_SIZE; i++) {
		for (ti = th_info_hash[i]; ti; ti = ti_next) {
			ti_next = ti->next;
			ti->next = th_info_freelist;
			th_info_freelist = ti;
		}
		th_info_hash[i] = NULL;
	}
}

#pragma mark process info routines

static bool
get_process_name(pid_t pid, char *buf, size_t bufsize)
{
	struct kinfo_proc kp;
	int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
	size_t len = sizeof(kp);

	if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0)
		return false;

	strlcpy(buf, kp.kp_proc.p_comm, bufsize);
	return true;
}

static pid_t
get_parent_pid(pid_t pid)
{
	struct kinfo_proc kp;
	int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
	size_t len = sizeof(kp);

	if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0)
		return -1;

	return kp.kp_eproc.e_ppid;
}

static bool
get_cmdline(pid_t pid, char *buf, size_t bufsize)
{
	int mib[] = {CTL_KERN, KERN_PROCARGS2, pid};
	size_t size = 0;
	char *procargs;
	int nargs;
	char *cp, *end;

	/* First, get the size needed */
	if (sysctl(mib, 3, NULL, &size, NULL, 0) != 0) {
		return false;
	}

	if (size == 0) {
		return false;
	}

	procargs = malloc(size);
	if (!procargs)
		return false;

	if (sysctl(mib, 3, procargs, &size, NULL, 0) != 0) {
		free(procargs);
		return false;
	}

	if (size < sizeof(nargs)) {
		free(procargs);
		return false;
	}

	memcpy(&nargs, procargs, sizeof(nargs));
	cp = procargs + sizeof(nargs);
	end = procargs + size;

	/* Skip the exec_path */
	while (cp < end && *cp != '\0')
		cp++;
	while (cp < end && *cp == '\0')
		cp++;

	/* Now copy all args, replacing \0 with space */
	size_t offset = 0;
	int argc = 0;
	while (cp < end && argc < nargs && offset < bufsize - 1) {
		if (*cp == '\0') {
			if (argc < nargs - 1)
				buf[offset++] = ' ';
			argc++;
			cp++;
		} else {
			buf[offset++] = *cp++;
		}
	}
	buf[offset] = '\0';

	free(procargs);
	return offset > 0;
}

static bool
is_git_process(pid_t pid)
{
	char procname[MAXCOMLEN + 1];
	if (!get_process_name(pid, procname, sizeof(procname)))
		return false;
	return strcmp(procname, "git") == 0;
}

static bool
is_index_lock_file(const char *pathname)
{
	if (!pathname || pathname[0] == '\0')
		return false;

	const char *filename = strrchr(pathname, '/');
	if (filename)
		filename++;
	else
		filename = pathname;

	return strcmp(filename, "index.lock") == 0;
}

#pragma mark syscall handlers

static void
event_enter(int type, ktrace_event_t event)
{
	th_info_t ti;
	pid_t pid;

	pid = ktrace_get_pid_for_thread(s, event->threadid);

	/* Only track git processes */
	if (!is_git_process(pid))
		return;

	ti = event_add(event->threadid, type, pid);
	ti->stime = event->timestamp;
	ti->arg1 = event->arg1;
	ti->arg2 = event->arg2;

	/* Capture command line NOW while process is definitely running */
	if (!get_cmdline(pid, ti->cmdline, sizeof(ti->cmdline)))
		strlcpy(ti->cmdline, "(unknown)", sizeof(ti->cmdline));

	/* Capture parent info NOW */
	ti->ppid = get_parent_pid(pid);
	if (ti->ppid > 0) {
		if (!get_process_name(ti->ppid, ti->parent_name, sizeof(ti->parent_name)))
			strlcpy(ti->parent_name, "(unknown)", sizeof(ti->parent_name));
		if (!get_cmdline(ti->ppid, ti->parent_cmdline, sizeof(ti->parent_cmdline)))
			strlcpy(ti->parent_cmdline, "(unknown)", sizeof(ti->parent_cmdline));
	} else {
		strlcpy(ti->parent_name, "(unknown)", sizeof(ti->parent_name));
		strlcpy(ti->parent_cmdline, "(unknown)", sizeof(ti->parent_cmdline));
	}
}

static void
event_exit(int type, ktrace_event_t event)
{
	th_info_t ti;
	struct timeval tv;
	struct tm *tm;
	char timestamp[32];

	ti = event_find(event->threadid, type);
	if (!ti)
		return;

	/* Check if this is an index.lock file */
	if (!is_index_lock_file(ti->pathname)) {
		event_delete(ti);
		return;
	}

	/* Get current time */
	gettimeofday(&tv, NULL);
	tm = localtime(&tv.tv_sec);
	strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm);

	/* Print compact output */
	printf("[%s.%06d] OPEN %s\n", timestamp, tv.tv_usec, ti->pathname);
	printf("  git[%d]: %s\n", ti->pid, ti->cmdline);
	printf("  parent %s[%d]: %s\n", ti->parent_name, ti->ppid, ti->parent_cmdline);
	fflush(stdout);

	event_delete(ti);
}

static void
handle_vfs_lookup(ktrace_event_t event)
{
	th_info_t ti;

	if (event->debugid & DBG_FUNC_START) {
		if ((ti = event_find(event->threadid, 0)) && !ti->vnodeid) {
			ti->vnodeid = event->arg1;
		}
	}

	if (event->debugid & DBG_FUNC_END) {
		if ((ti = event_find(event->threadid, 0)) && ti->vnodeid) {
			const char *pathname;
			pathname = ktrace_get_path_for_vp(s, ti->vnodeid);
			ti->vnodeid = 0;

			if (pathname && ti->pathname[0] == '\0') {
				strlcpy(ti->pathname, pathname, MAXPATHLEN);
			}
		}
	}
}

static bool
is_open_syscall(int type)
{
	switch (type) {
		case BSC_open:
		case BSC_open_nocancel:
		case BSC_open_extended:
		case BSC_openat:
		case BSC_openat_nocancel:
		case BSC_guarded_open_np:
		case BSC_open_dprotected_np:
		case BSC_guarded_open_dprotected_np:
			return true;
		default:
			return false;
	}
}

#pragma mark ktrace setup

static void
setup_ktrace_callbacks(void)
{
	/* VFS_LOOKUP for path resolution */
	ktrace_events_range(s, 0x3010000, 0x3020000, ^(ktrace_event_t event) {
		int type = event->debugid & KDBG_EVENTID_MASK;
		if (type == VFS_LOOKUP) {
			handle_vfs_lookup(event);
		}
	});

	/* BSD syscalls */
	ktrace_events_range(s, 0x40c0000, 0x40d0000, ^(ktrace_event_t event) {
		int type = event->debugid & KDBG_EVENTID_MASK;

		if (!is_open_syscall(type))
			return;

		if (event->debugid & DBG_FUNC_START) {
			event_enter(type, event);
		} else if (event->debugid & DBG_FUNC_END) {
			event_exit(type, event);
		}
	});
}

static void
exit_usage(void)
{
	fprintf(stderr, "Usage: git_index_lock_tracker\n");
	fprintf(stderr, "\n");
	fprintf(stderr, "Tracks OPEN syscalls by git processes for index.lock files.\n");
	fprintf(stderr, "Must be run as root.\n");
	exit(1);
}

int
main(int argc, char *argv[])
{
	int rv;

	if (argc > 1) {
		exit_usage();
	}

	if (geteuid() != 0) {
		fprintf(stderr, "This tool must be run as root.\n");
		exit(1);
	}

	s = ktrace_session_create();
	os_assert(s != NULL);

	/* Exclude ourselves */
	ktrace_exclude_process(s, "gitlocksnoop");

	/* Set up signal handling */
	ktrace_set_signal_handler(s);

	ktrace_set_completion_handler(s, ^{
		exit(0);
	});

	signal(SIGWINCH, SIG_IGN);

	setup_ktrace_callbacks();

	ktrace_set_dropped_events_handler(s, ^{
		fprintf(stderr, "Warning: buffer overrun, events generated too quickly\n");
		event_delete_all();
	});

	ktrace_session_set_default_event_names_enabled(s, KTRACE_FEATURE_DISABLED);
	ktrace_set_execnames_enabled(s, KTRACE_FEATURE_LAZY);
	ktrace_set_vnode_paths_enabled(s, true);
	ktrace_set_uuid_map_enabled(s, KTRACE_FEATURE_DISABLED);

	rv = ktrace_start(s, dispatch_get_main_queue());

	if (rv) {
		perror("ktrace_start");
		exit(1);
	}

	printf("Tracking git index.lock OPEN syscalls... Press Ctrl+C to stop.\n");
	fflush(stdout);

	dispatch_main();

	return 0;
}

