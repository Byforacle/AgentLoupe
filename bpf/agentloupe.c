// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2026 The AgentLoupe Authors
 *
 * agentloupe-collector: the user-space collector.
 *
 * Loads the eBPF programs, attaches TLS uprobes to the chosen targets inside
 * an explicit capture scope, and writes one JSON object per line to stdout:
 *
 *   {"type":"SESSION",...}   once, after every probe is attached
 *   {"function":"WRITE/SEND"|"READ/RECV",...}   one completed TLS call
 *   {"type":"PROP",...}      one label propagation step (R1-R14)
 *
 * Status goes to stderr: "AGENTLOUPE_READY ..." once probes are attached, and
 * "AGENTLOUPE_STATS ..." whenever a loss counter changes.
 */
#define _GNU_SOURCE
#include <argp.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#include "agentloupe.skel.h"
#include "agentloupe.h"
#include "collector_stats.h"
#include "proc_util.h"

#define COLLECTOR_VERSION "0.1.0-alpha"
#define MAX_BINARY_PATHS 8
#define MAX_EXCLUDE_PIDS 128
#define POLL_INTERVAL_MS 100
#define R13_AGG_SLOTS 256
#define R13_AGG_FLUSH_NS 500000000ULL

/* ---- Command line ---- */

const char *argp_program_version = "agentloupe-collector " COLLECTOR_VERSION;
const char *argp_program_bug_address = "https://github.com/Byforacle/AgentLoupe/issues";
static const char doc[] =
	"Capture LLM traffic at TLS call boundaries and trace its effects with eBPF.\n"
	"\n"
	"A capture scope is required: --pid, --uid, --target-tree, or --system-wide.\n"
	"\n"
	"EXAMPLES:\n"
	"  agentloupe-collector --target-tree 4242 > capture.jsonl\n"
	"  agentloupe-collector --pid 4242 --binary-path /usr/bin/node > capture.jsonl\n"
	"  agentloupe-collector --uid 1000 --no-payload > metadata.jsonl\n";

enum {
	OPT_BINARY_PATH = 1000,
	OPT_NET_PROP,
	OPT_EXCLUDE_PID,
	OPT_NO_PROP,
	OPT_NO_OPENSSL,
	OPT_NO_PAYLOAD,
	OPT_SYSTEM_WIDE,
};

static const struct argp_option options[] = {
	{ "pid", 'p', "PID", 0, "Capture TLS calls of this process only." },
	{ "uid", 'u', "UID", 0, "Capture TLS calls of processes running as this user." },
	{ "target-tree", 't', "PID", 0,
	  "Capture TLS calls of this process and every descendant it starts." },
	{ "system-wide", OPT_SYSTEM_WIDE, NULL, 0,
	  "Capture TLS calls of every process on the host (explicit opt-in)." },
	{ "binary-path", OPT_BINARY_PATH, "PATH", 0,
	  "Also attach to an executable or library with its own TLS code (repeatable)." },
	{ "no-openssl", OPT_NO_OPENSSL, NULL, 0, "Do not attach to the system OpenSSL library." },
	{ "no-payload", OPT_NO_PAYLOAD, NULL, 0,
	  "Emit metadata and semantic fields only; never copy TLS or file payloads." },
	{ "no-prop", OPT_NO_PROP, NULL, 0, "Do not emit propagation (PROP) records." },
	{ "net-prop", OPT_NET_PROP, "MODE", 0,
	  "Network propagation: off, accept, state, full (default: off)." },
	{ "comm", 'c', "COMMAND", 0,
	  "Only emit TLS records whose command name matches exactly." },
	{ "exclude-pid", OPT_EXCLUDE_PID, "PID", 0,
	  "Ignore this process for capture and output (repeatable)." },
	{ "verbose", 'v', NULL, 0, "Print libbpf and attach diagnostics." },
	{},
};

static struct config {
	enum capture_scope scope;
	int scopes_given;
	pid_t pid;
	uid_t uid;
	bool openssl;
	bool payload;
	bool prop_output;
	int net_prop;
	const char *comm;
	const char *binary_paths[MAX_BINARY_PATHS];
	int binary_path_count;
	pid_t exclude_pids[MAX_EXCLUDE_PIDS];
	int exclude_pid_count;
	bool verbose;
} cfg = {
	.scope = SCOPE_NONE,
	.openssl = true,
	.payload = true,
	.prop_output = true,
	.net_prop = NET_PROP_OFF,
};

static const char *net_prop_names[] = {
	[NET_PROP_OFF] = "off",
	[NET_PROP_ACCEPT] = "accept",
	[NET_PROP_STATE] = "state",
	[NET_PROP_FULL] = "full",
};

static const char *scope_names[] = {
	[SCOPE_NONE] = "none",
	[SCOPE_PID] = "pid",
	[SCOPE_UID] = "uid",
	[SCOPE_TREE] = "tree",
	[SCOPE_SYSTEM] = "system",
};

static bool parse_long(const char *arg, long min, long max, long *out)
{
	char *end = NULL;
	long value;

	errno = 0;
	value = strtol(arg, &end, 10);
	if (errno || !end || *end || end == arg || value < min || value > max)
		return false;
	*out = value;
	return true;
}

static error_t parse_opt(int key, char *arg, struct argp_state *state)
{
	long value;

	switch (key) {
	case 'p':
	case 't':
		if (!parse_long(arg, 1, INT32_MAX, &value))
			argp_error(state, "invalid PID: %s", arg);
		cfg.pid = (pid_t)value;
		cfg.scope = key == 'p' ? SCOPE_PID : SCOPE_TREE;
		cfg.scopes_given++;
		break;
	case 'u':
		if (!parse_long(arg, 0, UINT32_MAX - 1, &value))
			argp_error(state, "invalid UID: %s", arg);
		cfg.uid = (uid_t)value;
		cfg.scope = SCOPE_UID;
		cfg.scopes_given++;
		break;
	case OPT_SYSTEM_WIDE:
		cfg.scope = SCOPE_SYSTEM;
		cfg.scopes_given++;
		break;
	case OPT_BINARY_PATH:
		if (cfg.binary_path_count >= MAX_BINARY_PATHS)
			argp_error(state, "at most %d --binary-path values", MAX_BINARY_PATHS);
		if (*arg)
			cfg.binary_paths[cfg.binary_path_count++] = arg;
		break;
	case OPT_NO_OPENSSL:
		cfg.openssl = false;
		break;
	case OPT_NO_PAYLOAD:
		cfg.payload = false;
		break;
	case OPT_NO_PROP:
		cfg.prop_output = false;
		break;
	case OPT_NET_PROP:
		cfg.net_prop = -1;
		for (int i = 0; i <= NET_PROP_FULL; i++) {
			if (strcmp(arg, net_prop_names[i]) == 0)
				cfg.net_prop = i;
		}
		if (cfg.net_prop < 0)
			argp_error(state, "invalid --net-prop mode: %s (off, accept, state, full)", arg);
		break;
	case 'c':
		cfg.comm = arg;
		break;
	case OPT_EXCLUDE_PID:
		if (cfg.exclude_pid_count >= MAX_EXCLUDE_PIDS)
			argp_error(state, "at most %d --exclude-pid values", MAX_EXCLUDE_PIDS);
		if (!parse_long(arg, 1, INT32_MAX, &value))
			argp_error(state, "invalid --exclude-pid value: %s", arg);
		cfg.exclude_pids[cfg.exclude_pid_count++] = (pid_t)value;
		break;
	case 'v':
		cfg.verbose = true;
		break;
	case ARGP_KEY_END:
		if (cfg.scopes_given == 0)
			argp_error(state, "refusing to capture without a scope: pass --pid, --uid, "
					  "--target-tree, or --system-wide");
		if (cfg.scopes_given > 1)
			argp_error(state, "--pid, --uid, --target-tree and --system-wide are exclusive");
		break;
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static bool pid_excluded(pid_t pid)
{
	if (pid <= 0)
		return false;
	if (pid == getpid())
		return true;
	for (int i = 0; i < cfg.exclude_pid_count; i++) {
		if (cfg.exclude_pids[i] == pid)
			return true;
	}
	return false;
}

/* ---- JSON output ----
 * Every string is escaped. Captured byte buffers keep valid UTF-8 sequences
 * literally and write any other byte as \u00XX, so a reader can recover the
 * exact bytes (see web/consumer/record_decoder.py). */

static bool json_first;

static void json_open(void)
{
	putchar('{');
	json_first = true;
}

static void json_close(void)
{
	fputs("}\n", stdout);
	fflush(stdout);
}

static void json_key(const char *key)
{
	if (!json_first)
		putchar(',');
	json_first = false;
	printf("\"%s\":", key);
}

/* Length of a well-formed UTF-8 sequence at p (2..4), or 0. */
static int utf8_sequence_len(const unsigned char *p, size_t avail)
{
	unsigned int cp;
	int len;

	if (p[0] >= 0xC2 && p[0] <= 0xDF)
		len = 2;
	else if (p[0] >= 0xE0 && p[0] <= 0xEF)
		len = 3;
	else if (p[0] >= 0xF0 && p[0] <= 0xF4)
		len = 4;
	else
		return 0;
	if ((size_t)len > avail)
		return 0;
	for (int i = 1; i < len; i++) {
		if ((p[i] & 0xC0) != 0x80)
			return 0;
	}
	if (len == 3) {
		cp = ((p[0] & 0x0Fu) << 12) | ((p[1] & 0x3Fu) << 6) | (p[2] & 0x3Fu);
		if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))
			return 0;
	} else if (len == 4) {
		cp = ((p[0] & 0x07u) << 18) | ((p[1] & 0x3Fu) << 12) |
		     ((p[2] & 0x3Fu) << 6) | (p[3] & 0x3Fu);
		if (cp < 0x10000 || cp > 0x10FFFF)
			return 0;
	}
	return len;
}

static void json_escaped_bytes(const unsigned char *buf, size_t len)
{
	putchar('"');
	for (size_t i = 0; i < len; i++) {
		unsigned char c = buf[i];
		int seq;

		switch (c) {
		case '"': fputs("\\\"", stdout); continue;
		case '\\': fputs("\\\\", stdout); continue;
		case '\n': fputs("\\n", stdout); continue;
		case '\r': fputs("\\r", stdout); continue;
		case '\t': fputs("\\t", stdout); continue;
		case '\b': fputs("\\b", stdout); continue;
		case '\f': fputs("\\f", stdout); continue;
		}
		if (c >= 0x20 && c < 0x7F) {
			putchar(c);
		} else if (c >= 0x80 && (seq = utf8_sequence_len(buf + i, len - i)) > 0) {
			fwrite(buf + i, 1, (size_t)seq, stdout);
			i += (size_t)seq - 1;
		} else {
			printf("\\u%04x", c);
		}
	}
	putchar('"');
}

static void json_str(const char *key, const void *value, size_t max_len)
{
	json_key(key);
	json_escaped_bytes(value, strnlen(value, max_len));
}

static void json_u64(const char *key, unsigned long long value)
{
	json_key(key);
	printf("%llu", value);
}

static void json_i64(const char *key, long long value)
{
	json_key(key);
	printf("%lld", value);
}

static void json_bool(const char *key, bool value)
{
	json_key(key);
	fputs(value ? "true" : "false", stdout);
}

static void json_null(const char *key)
{
	json_key(key);
	fputs("null", stdout);
}

static const char *semantic_class_name(int cls)
{
	switch (cls) {
	case SEM_P: return "PROMPT";
	case SEM_R: return "RESPONSE";
	case SEM_T: return "TOOL_CALL";
	case SEM_M: return "MCP";
	case SEM_MC: return "MCP_CALL";
	default: return "UNKNOWN";
	}
}

static void json_markers(__u8 role, __u8 tc, __u8 cnt, __u8 jr, __u8 mcp, __u8 tu, __u8 sr)
{
	json_key("markers");
	printf("{\"role\":%u,\"tool_calls\":%u,\"content\":%u,\"jsonrpc\":%u,"
	       "\"method\":%u,\"type_tool_use\":%u,\"stop_reason\":%u}",
	       role, tc, cnt, jr, mcp, tu, sr);
}

static void json_correlation(__u64 event_id, __u64 chain_id, __u8 mask,
			     const __u8 ids[TOOL_SLOTS][TOOL_ID_LEN],
			     const __u8 *msg_id, const __u8 *req_id, const __u8 *traceparent)
{
	bool first = true;

	json_u64("event_id", event_id);
	json_u64("chain_id", chain_id);
	json_u64("tool_active_mask", mask);
	json_key("tool_call_ids");
	putchar('[');
	for (int i = 0; i < TOOL_SLOTS; i++) {
		size_t len;

		if (!(mask & (1u << i)) || ids[i][0] == 0)
			continue;
		if (!first)
			putchar(',');
		first = false;
		len = strnlen((const char *)ids[i], TOOL_ID_LEN);
		json_escaped_bytes(ids[i], len);
	}
	putchar(']');
	json_str("message_id", msg_id, MSG_ID_LEN);
	json_str("request_id", req_id, REQID_LEN);
	json_str("traceparent", traceparent, TRACE_LEN);
}

/* ---- TLS records ---- */

static int on_tls_record(void *ctx, void *data, size_t size)
{
	const struct tls_record *rec = data;
	__u32 captured = rec->captured;

	(void)ctx;
	if (size < sizeof(*rec) - sizeof(rec->payload))
		return 0;
	if (pid_excluded((pid_t)rec->pid))
		return 0;
	if (cfg.comm && strncmp(cfg.comm, rec->comm, TASK_COMM_LEN) != 0)
		return 0;
	if (captured > TLS_PAYLOAD_MAX || !cfg.payload)
		captured = 0;

	json_open();
	json_key("function");
	fputs(rec->dir == TLS_DIR_WRITE ? "\"WRITE/SEND\"" : "\"READ/RECV\"", stdout);
	json_u64("timestamp_ns", rec->ts_ns);
	json_str("comm", rec->comm, TASK_COMM_LEN);
	json_u64("pid", rec->pid);
	json_u64("tid", rec->tid);
	json_u64("uid", rec->uid);
	json_u64("len", rec->size);
	json_u64("buf_size", captured);
	json_key("latency_ms");
	printf("%.3f", (double)rec->latency_ns / 1e6);
	json_u64("cls", rec->cls);
	json_key("cls_name");
	printf("\"%s\"", semantic_class_name(rec->cls));
	json_markers(rec->role, rec->tc, rec->cnt, rec->jr, rec->mcp, rec->tu, rec->sr);
	if (!cfg.payload) {
		json_null("data");
		json_key("payload");
		fputs("\"omitted\"", stdout);
	} else if (captured) {
		json_key("data");
		json_escaped_bytes(rec->payload, captured);
		json_bool("truncated", captured < rec->size);
		if (captured < rec->size)
			json_u64("bytes_lost", rec->size - captured);
	} else {
		json_null("data");
		json_bool("truncated", true);
		json_u64("bytes_lost", rec->size);
	}
	json_correlation(rec->event_id, rec->chain_id, rec->tool_active_mask, rec->tool_ids,
			 rec->msg_id, rec->req_id, rec->traceparent);
	json_close();
	return 0;
}

/* ---- Propagation records ---- */

static const char *rule_name(int rule, bool aggregated)
{
	switch (rule) {
	case PROP_R1: return "R1_THREAD_ATTACH";
	case PROP_R3: return "R3_FORK_INHERIT";
	case PROP_R4: return "R4_WRITE_LABEL";
	case PROP_R5: return "R5_CONNECT_LABEL";
	case PROP_R6: return "R6_EXEC_INHERIT";
	case PROP_R8: return "R8_FILE_ATTACH";
	case PROP_R9: return "R9_READ_LABEL";
	case PROP_R10: return "R10_CLOSE";
	case PROP_R11: return "R11_ACCEPT_LABEL";
	case PROP_R12: return "R12_NET_SEND_LABEL";
	case PROP_R13: return aggregated ? "R13_NET_RECV_AGG" : "R13_NET_RECV_LABEL";
	case PROP_R14: return "R14_FD_ALIAS";
	default: return "UNKNOWN_RULE";
	}
}

static const char *relation_name(__u8 relation)
{
	switch (relation) {
	case R8_REL_STALE_CHAIN: return "stale_chain";
	case R8_REL_FOREIGN_SESSION: return "foreign_session";
	case R8_REL_SAME_CHAIN_NOOP: return "same_chain_noop";
	case R8_REL_PARENT_CHAIN: return "parent_chain";
	default: return "none";
	}
}

static void json_addr(const char *key, __u16 family, __u32 v4, const __u8 *v6)
{
	json_key(key);
	if (family == 2) {
		const unsigned char *b = (const unsigned char *)&v4;

		printf("\"%u.%u.%u.%u\"", b[0], b[1], b[2], b[3]);
	} else if (family == 10) {
		putchar('"');
		for (int i = 0; i < 16; i += 2)
			printf("%s%02x%02x", i ? ":" : "", v6[i], v6[i + 1]);
		putchar('"');
	} else {
		fputs("\"\"", stdout);
	}
}

static void json_net(const struct prop_evt *pe)
{
	json_key("net");
	json_open();
	json_u64("sock_ptr", pe->sock_ptr);
	json_u64("netns", pe->netns);
	json_u64("family", pe->family);
	json_u64("proto", pe->proto);
	json_u64("dir", pe->net_dir);
	json_i64("ret", pe->net_ret);
	json_u64("bytes", pe->net_bytes);
	json_bool("payload_sampled", pe->payload_sampled);
	json_i64("src_fd", pe->src_fd);
	json_i64("dst_fd", pe->dst_fd);
	json_u64("sport", pe->sport);
	json_u64("dport", pe->dport);
	json_addr("saddr", pe->family, pe->saddr4, pe->saddr6);
	json_addr("daddr", pe->family, pe->daddr4, pe->daddr6);
	putchar('}');
	json_first = false;
}

static void json_sample(const char *key, const __u8 *buf, __u32 len)
{
	if (!cfg.payload || len == 0 || len > WBUF_LEN)
		return;
	json_key(key);
	json_escaped_bytes(buf, len);
}

static void json_related(const struct prop_evt *pe)
{
	json_u64("related_chain_id", pe->related_chain_id);
	json_u64("related_det_pid", pe->related_det_pid);
	json_u64("relation", pe->relation);
	json_key("relation_name");
	printf("\"%s\"", relation_name(pe->relation));
}

struct r13_aggregate {
	__u32 count;
	__u64 first_ts;
	__u64 last_ts;
	__u64 total_bytes;
};

static void print_prop(const struct prop_evt *pe, const struct r13_aggregate *agg)
{
	json_open();
	json_key("type");
	fputs("\"PROP\"", stdout);
	json_u64("rule", pe->rule);
	json_key("rule_name");
	printf("\"%s\"", rule_name(pe->rule, agg != NULL));
	json_u64("timestamp_ns", pe->ts);
	if (agg) {
		json_key("aggregation");
		fputs("\"net_recv\"", stdout);
		json_u64("count", agg->count);
		json_u64("total_bytes", agg->total_bytes);
		json_u64("first_timestamp_ns", agg->first_ts);
		json_u64("last_timestamp_ns", agg->last_ts);
	}
	json_u64("pid", pe->pid);
	json_u64("tid", pe->tid);
	json_u64("ppid", pe->ppid);
	json_u64("ptid", pe->ptid);
	json_str("comm", pe->comm, TASK_COMM_LEN);
	json_u64("cls", pe->cls);
	json_key("cls_name");
	printf("\"%s\"", semantic_class_name(pe->cls));
	json_u64("ttl_cat", pe->ttl_cat);
	json_markers(pe->role, pe->tc, pe->cnt, pe->jr, pe->mcp, pe->tu, pe->sr);

	switch (pe->rule) {
	case PROP_R4:
		json_i64("fd", pe->fd);
		json_u64("ino", pe->ino);
		json_u64("igen", pe->igen);
		json_str("fpath", pe->fpath, FPATH_LEN);
		json_u64("wcap", cfg.payload ? pe->wcap : 0);
		json_sample("wbuf", pe->wbuf, pe->wcap);
		break;
	case PROP_R6:
		json_u64("ino", pe->ino);
		json_u64("igen", pe->igen);
		json_str("exe_path", pe->fpath, FPATH_LEN);
		json_u64("inode_cls", pe->inode_cls);
		json_u64("inode_ttl", pe->inode_ttl);
		if (pe->argv_len > 0 && pe->argv_len <= ARGV_LEN) {
			__u32 len = pe->argv_len;

			while (len > 0 && pe->argv_buf[len - 1] == 0)
				len--;   /* drop the terminator after the last argument */
			json_u64("argv_len", pe->argv_len);
			json_key("cmdline");
			json_escaped_bytes(pe->argv_buf, len);
		} else {
			json_u64("argv_len", 0);
			json_null("cmdline");
		}
		break;
	case PROP_R8:
		json_i64("fd", pe->fd);
		json_u64("ino", pe->ino);
		json_u64("igen", pe->igen);
		json_str("fpath", pe->fpath, FPATH_LEN);
		json_u64("inode_cls", pe->inode_cls);
		json_u64("inode_ttl", pe->inode_ttl);
		json_u64("propagated", pe->propagated);
		json_related(pe);
		break;
	case PROP_R9:
		json_i64("fd", pe->fd);
		if (pe->fpath[0])
			json_str("fpath", pe->fpath, FPATH_LEN);
		json_u64("wcap", cfg.payload ? pe->wcap : 0);
		json_sample("rbuf", pe->wbuf, pe->wcap);
		break;
	case PROP_R5:
	case PROP_R11:
	case PROP_R12:
	case PROP_R13:
	case PROP_R14:
		json_i64("fd", pe->fd);
		json_net(pe);
		break;
	}
	if (pe->rule != PROP_R8 && pe->related_chain_id)
		json_related(pe);

	json_correlation(pe->event_id, pe->chain_id, pe->tool_active_mask, pe->tool_ids,
			 pe->msg_id, pe->req_id, pe->traceparent);
	json_u64("det_pid", pe->det_pid);
	json_close();
}

/* In full network mode, every recv on a labeled socket produces an R13 event.
 * Runs of events on the same socket and chain are folded into one record. */
struct r13_slot {
	bool used;
	struct prop_evt first;
	struct r13_aggregate agg;
	__s32 last_ret;
};

static struct r13_slot r13_slots[R13_AGG_SLOTS];

static bool r13_same_stream(const struct prop_evt *a, const struct prop_evt *b)
{
	return a->chain_id == b->chain_id && a->pid == b->pid && a->tid == b->tid &&
	       a->fd == b->fd && a->sock_ptr == b->sock_ptr && a->netns == b->netns &&
	       a->family == b->family && a->proto == b->proto &&
	       a->saddr4 == b->saddr4 && a->daddr4 == b->daddr4 &&
	       a->sport == b->sport && a->dport == b->dport &&
	       memcmp(a->saddr6, b->saddr6, sizeof(a->saddr6)) == 0 &&
	       memcmp(a->daddr6, b->daddr6, sizeof(a->daddr6)) == 0;
}

static void r13_flush(struct r13_slot *slot)
{
	struct prop_evt pe;

	if (!slot->used)
		return;
	pe = slot->first;
	pe.ts = slot->agg.last_ts;
	pe.net_ret = slot->last_ret;
	pe.net_bytes = slot->agg.total_bytes > UINT32_MAX ? UINT32_MAX
							   : (__u32)slot->agg.total_bytes;
	print_prop(&pe, &slot->agg);
	memset(slot, 0, sizeof(*slot));
}

static void r13_flush_idle(__u64 now_ns)
{
	for (int i = 0; i < R13_AGG_SLOTS; i++) {
		if (r13_slots[i].used &&
		    (now_ns == 0 || now_ns - r13_slots[i].agg.last_ts >= R13_AGG_FLUSH_NS))
			r13_flush(&r13_slots[i]);
	}
}

static void r13_add(const struct prop_evt *pe)
{
	struct r13_slot *slot = NULL, *free_slot = NULL;

	r13_flush_idle(pe->ts);
	for (int i = 0; i < R13_AGG_SLOTS && !slot; i++) {
		if (r13_slots[i].used && r13_same_stream(&r13_slots[i].first, pe))
			slot = &r13_slots[i];
		else if (!r13_slots[i].used && !free_slot)
			free_slot = &r13_slots[i];
	}
	if (!slot) {
		slot = free_slot ? free_slot : &r13_slots[0];
		r13_flush(slot);
		slot->used = true;
		slot->first = *pe;
		slot->agg.first_ts = pe->ts;
	}
	slot->agg.last_ts = pe->ts;
	slot->agg.total_bytes += pe->net_bytes;
	slot->agg.count++;
	slot->last_ret = pe->net_ret;
}

static void on_prop_event(void *ctx, int cpu, void *data, __u32 size)
{
	const struct prop_evt *pe = data;

	(void)ctx;
	(void)cpu;
	if (!cfg.prop_output || size < sizeof(*pe))
		return;
	if (pid_excluded(pe->pid) || pid_excluded(pe->ppid) ||
	    pid_excluded(pe->det_pid) || pid_excluded(pe->related_det_pid))
		return;
	if (pe->rule == PROP_R14 && cfg.net_prop < NET_PROP_FULL)
		return;
	if (pe->rule == PROP_R13 && cfg.net_prop == NET_PROP_FULL) {
		r13_add(pe);
		return;
	}
	r13_flush_idle(pe->ts);
	print_prop(pe, NULL);
}

/* ---- Probe attachment ---- */

static struct bpf_link **links;
static int link_count, link_cap;

static bool keep_link(struct bpf_link *link)
{
	if (!link)
		return false;
	if (link_count == link_cap) {
		int cap = link_cap ? link_cap * 2 : 64;
		struct bpf_link **grown = realloc(links, (size_t)cap * sizeof(*links));

		if (!grown) {
			bpf_link__destroy(link);
			return false;
		}
		links = grown;
		link_cap = cap;
	}
	links[link_count++] = link;
	return true;
}

static void destroy_links(void)
{
	for (int i = 0; i < link_count; i++)
		bpf_link__destroy(links[i]);
	free(links);
	links = NULL;
	link_count = link_cap = 0;
}

static struct file_set tls_targets;

static struct bpf_link *attach_uprobe(struct bpf_program *prog, pid_t pid, const char *path,
				      const char *symbol, size_t offset, bool retprobe)
{
	LIBBPF_OPTS(bpf_uprobe_opts, opts, .func_name = symbol, .retprobe = retprobe);

	return bpf_program__attach_uprobe_opts(prog, pid, path, offset, &opts);
}

/* Attach entry and return probes for OpenSSL-compatible symbols. Returns the
 * number of functions covered; SSL_read and SSL_write must both attach. */
static int attach_tls_symbols(struct agentloupe_bpf *obj, const char *path, pid_t pid)
{
	const struct {
		const char *symbol;
		struct bpf_program *enter, *leave;
		bool required;
	} table[] = {
		{ "SSL_read", obj->progs.tls_rw_enter, obj->progs.tls_read_exit, true },
		{ "SSL_write", obj->progs.tls_rw_enter, obj->progs.tls_write_exit, true },
		{ "SSL_read_ex", obj->progs.tls_rw_ex_enter, obj->progs.tls_read_ex_exit, false },
		{ "SSL_write_ex", obj->progs.tls_rw_ex_enter, obj->progs.tls_write_ex_exit, false },
	};
	int covered = 0;

	for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
		struct bpf_link *enter = attach_uprobe(table[i].enter, pid, path,
						       table[i].symbol, 0, false);
		struct bpf_link *leave = enter ? attach_uprobe(table[i].leave, pid, path,
							       table[i].symbol, 0, true)
					       : NULL;

		if (enter && leave) {
			keep_link(enter);
			keep_link(leave);
			covered++;
		} else {
			bpf_link__destroy(enter);
			if (table[i].required)
				return covered;
		}
	}
	return covered;
}

static bool attach_boringssl(struct agentloupe_bpf *obj, const char *path, pid_t pid)
{
	struct boringssl_entry_points ep;
	struct bpf_link *l[4];

	if (!find_boringssl_entry_points(path, &ep, cfg.verbose))
		return false;
	l[0] = attach_uprobe(obj->progs.tls_rw_enter, pid, path, NULL, ep.read_off, false);
	l[1] = attach_uprobe(obj->progs.tls_read_exit, pid, path, NULL, ep.read_off, true);
	l[2] = attach_uprobe(obj->progs.tls_rw_enter, pid, path, NULL, ep.write_off, false);
	l[3] = attach_uprobe(obj->progs.tls_write_exit, pid, path, NULL, ep.write_off, true);
	if (!l[0] || !l[1] || !l[2] || !l[3]) {
		for (int i = 0; i < 4; i++)
			bpf_link__destroy(l[i]);
		return false;
	}
	for (int i = 0; i < 4; i++)
		keep_link(l[i]);
	return true;
}

static void attach_tls_target(struct agentloupe_bpf *obj, const char *path, pid_t pid,
			      bool try_boringssl)
{
	if (!file_set_add(&tls_targets, path)) {
		if (access(path, R_OK) != 0)
			fprintf(stderr, "warning: cannot read TLS target %s\n", path);
		return;
	}
	if (attach_tls_symbols(obj, path, pid) >= 2) {
		if (cfg.verbose)
			fprintf(stderr, "TLS probes attached by symbol: %s\n", path);
		return;
	}
	if (try_boringssl && attach_boringssl(obj, path, pid)) {
		fprintf(stderr, "TLS probes attached to stripped BoringSSL: %s\n", path);
		return;
	}
	tls_targets.count--;
	fprintf(stderr, "warning: no TLS functions found in %s\n", path);
}

static void attach_tls_targets(struct agentloupe_bpf *obj)
{
	pid_t uprobe_pid = cfg.scope == SCOPE_PID ? cfg.pid : -1;
	char path[PATH_MAX];

	if (cfg.openssl) {
		bool found = cfg.scope == SCOPE_PID &&
			     find_mapped_library(cfg.pid, "libssl.so", path, sizeof(path));

		if (!found)
			found = find_system_library("libssl.so", path, sizeof(path));
		if (found)
			attach_tls_target(obj, path, uprobe_pid, false);
		else
			fprintf(stderr, "warning: system OpenSSL library not found\n");

		/* Private libssl copies (containers, bundled runtimes) are only
		 * scanned for when the user opted into system-wide capture. */
		if (cfg.scope == SCOPE_SYSTEM) {
			struct file_set copies = {};

			collect_mapped_libraries("libssl.so", &copies);
			for (int i = 0; i < copies.count; i++)
				attach_tls_target(obj, copies.path[i], -1, false);
		}
	}
	for (int i = 0; i < cfg.binary_path_count; i++)
		attach_tls_target(obj, cfg.binary_paths[i], uprobe_pid, true);
}

static bool name_has_prefix(const char *name, const char *prefix)
{
	return strncmp(name, prefix, strlen(prefix)) == 0;
}

/* Decide which programs load: network rules follow --net-prop, the process
 * tree hooks only exist in tree scope, and pread-based R9 stays off. */
static void select_programs(struct agentloupe_bpf *obj)
{
	bool accept = cfg.net_prop == NET_PROP_ACCEPT || cfg.net_prop == NET_PROP_FULL;
	bool state = cfg.net_prop >= NET_PROP_STATE;
	struct bpf_program *prog;

	bpf_object__for_each_program(prog, obj->obj) {
		const char *name = bpf_program__name(prog);

		if (name_has_prefix(name, "r11_"))
			bpf_program__set_autoload(prog, accept);
		else if (name_has_prefix(name, "r12_") || name_has_prefix(name, "r13_") ||
			 name_has_prefix(name, "r14_"))
			bpf_program__set_autoload(prog, state);
		else if (name_has_prefix(name, "r9_pread_"))
			bpf_program__set_autoload(prog, false);
		else if (name_has_prefix(name, "scope_track_"))
			bpf_program__set_autoload(prog, cfg.scope == SCOPE_TREE);
	}
}

/* Attach every loaded kernel-side program (kprobes, kretprobes, tp_btf).
 * Uprobes are attached per TLS target instead. */
static int attach_kernel_programs(struct agentloupe_bpf *obj)
{
	struct bpf_program *prog;
	int failed = 0;

	bpf_object__for_each_program(prog, obj->obj) {
		const char *sec = bpf_program__section_name(prog);
		struct bpf_link *link;

		if (!bpf_program__autoload(prog) || name_has_prefix(sec, "uprobe") ||
		    name_has_prefix(sec, "uretprobe"))
			continue;
		link = bpf_program__attach(prog);
		if (!keep_link(link)) {
			fprintf(stderr, "warning: failed to attach %s (%s)\n",
				bpf_program__name(prog), sec);
			failed++;
		}
	}
	return failed;
}

/* ---- Scope maps ---- */

static void add_scope_tgid(pid_t pid, void *ctx)
{
	int fd = *(int *)ctx;
	__u32 key = (__u32)pid;
	__u8 one = 1;

	bpf_map_update_elem(fd, &key, &one, BPF_ANY);
}

static int seed_scope(struct agentloupe_bpf *obj)
{
	int fd = bpf_map__fd(obj->maps.scope_tgids);
	int descendants;

	add_scope_tgid(cfg.pid, &fd);
	/* The root may already have children (attaching to a running agent). */
	descendants = visit_descendants(cfg.pid, add_scope_tgid, &fd);
	if (cfg.verbose)
		fprintf(stderr, "scope: process tree %d (+%d existing descendants)\n",
			cfg.pid, descendants);
	return 0;
}

static int seed_exclusions(struct agentloupe_bpf *obj)
{
	int fd = bpf_map__fd(obj->maps.excluded_pids);
	__u8 one = 1;
	__u32 self = (__u32)getpid();

	if (bpf_map_update_elem(fd, &self, &one, BPF_ANY))
		return -errno;
	for (int i = 0; i < cfg.exclude_pid_count; i++) {
		__u32 pid = (__u32)cfg.exclude_pids[i];

		if (bpf_map_update_elem(fd, &pid, &one, BPF_ANY))
			return -errno;
	}
	return 0;
}

/* ---- Session header ---- */

static __u64 clock_ns(clockid_t clock)
{
	struct timespec ts;

	clock_gettime(clock, &ts);
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static void print_session(void)
{
	unsigned char rnd[16] = {};
	char run_id[33];

	if (getrandom(rnd, sizeof(rnd), 0) != (ssize_t)sizeof(rnd)) {
		__u64 t = clock_ns(CLOCK_REALTIME) ^ ((__u64)getpid() << 32);

		memcpy(rnd, &t, sizeof(t));
	}
	for (int i = 0; i < 16; i++)
		snprintf(run_id + i * 2, 3, "%02x", rnd[i]);

	json_open();
	json_key("type");
	fputs("\"SESSION\"", stdout);
	json_str("run_id", run_id, sizeof(run_id));
	json_str("collector_version", COLLECTOR_VERSION, 32);
	/* Kernel timestamps are CLOCK_MONOTONIC; this pair maps them to wall time. */
	json_u64("monotonic_ns", clock_ns(CLOCK_MONOTONIC));
	json_u64("realtime_ns", clock_ns(CLOCK_REALTIME));
	json_key("scope");
	json_open();
	json_str("mode", scope_names[cfg.scope], 16);
	if (cfg.scope == SCOPE_PID || cfg.scope == SCOPE_TREE)
		json_u64("pid", cfg.pid);
	if (cfg.scope == SCOPE_UID)
		json_u64("uid", cfg.uid);
	putchar('}');
	json_first = false;
	json_bool("payload", cfg.payload);
	json_str("net_prop", net_prop_names[cfg.net_prop], 16);
	json_key("tls_targets");
	putchar('[');
	for (int i = 0; i < tls_targets.count; i++) {
		if (i)
			putchar(',');
		json_escaped_bytes((const unsigned char *)tls_targets.path[i],
				   strlen(tls_targets.path[i]));
	}
	putchar(']');
	json_close();
}

/* ---- Main loop ---- */

static volatile sig_atomic_t stop_requested;

static void on_signal(int signo)
{
	(void)signo;
	stop_requested = 1;
}

static int libbpf_log(enum libbpf_print_level level, const char *fmt, va_list args)
{
	if (level == LIBBPF_DEBUG && !cfg.verbose)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static int run_event_loop(struct ring_buffer *rb, struct perf_buffer *pb,
			  struct collector_stats_reader *stats)
{
	struct epoll_event ev = { .events = EPOLLIN }, ready[2];
	int ep = epoll_create1(EPOLL_CLOEXEC);
	__u64 last_tick = clock_ns(CLOCK_MONOTONIC);
	int err = 0;

	if (ep < 0)
		return -errno;
	ev.data.u32 = 0;
	epoll_ctl(ep, EPOLL_CTL_ADD, ring_buffer__epoll_fd(rb), &ev);
	ev.data.u32 = 1;
	epoll_ctl(ep, EPOLL_CTL_ADD, perf_buffer__epoll_fd(pb), &ev);

	while (!stop_requested) {
		int n = epoll_wait(ep, ready, 2, POLL_INTERVAL_MS);
		__u64 now;

		if (n < 0 && errno != EINTR) {
			err = -errno;
			break;
		}
		for (int i = 0; i < n; i++) {
			int rc = ready[i].data.u32 == 0 ? ring_buffer__consume(rb)
							 : perf_buffer__consume(pb);

			if (rc < 0 && rc != -EINTR) {
				fprintf(stderr, "error: consuming events failed: %d\n", rc);
				stop_requested = 1;
				err = rc;
			}
		}
		if (ferror(stdout)) {
			err = -EPIPE;   /* the reader went away */
			break;
		}
		now = clock_ns(CLOCK_MONOTONIC);
		if (now - last_tick >= 500000000ULL) {
			r13_flush_idle(now);
			report_collector_stats(stats, false);
			last_tick = now;
		}
	}
	/* Drain what is already queued before exiting. */
	ring_buffer__consume(rb);
	perf_buffer__consume(pb);
	close(ep);
	return err;
}

int main(int argc, char **argv)
{
	static const struct argp argp = { options, parse_opt, NULL, doc };
	struct collector_stats_reader stats = { .map_fd = -1 };
	struct agentloupe_bpf *obj = NULL;
	struct ring_buffer *rb = NULL;
	struct perf_buffer *pb = NULL;
	struct sigaction sa = { .sa_handler = on_signal };
	int err;

	err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
	if (err)
		return err;

	libbpf_set_print(libbpf_log);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	obj = agentloupe_bpf__open();
	if (!obj) {
		fprintf(stderr, "error: failed to open the BPF object\n");
		return 1;
	}
	obj->rodata->scope_mode = cfg.scope;
	obj->rodata->targ_pid = cfg.scope == SCOPE_PID ? (__u32)cfg.pid : 0;
	obj->rodata->targ_uid = cfg.scope == SCOPE_UID ? (__u32)cfg.uid : 0;
	obj->rodata->net_prop_mode = cfg.net_prop;
	obj->rodata->copy_payload = cfg.payload;
	select_programs(obj);

	err = agentloupe_bpf__load(obj);
	if (err) {
		fprintf(stderr, "error: failed to load BPF programs: %d\n", err);
		goto out;
	}
	err = seed_exclusions(obj);
	if (!err && cfg.scope == SCOPE_TREE)
		err = seed_scope(obj);
	if (err) {
		fprintf(stderr, "error: failed to configure scope maps: %d\n", err);
		goto out;
	}

	stats.map_fd = bpf_map__fd(obj->maps.collector_stats);
	stats.ncpus = libbpf_num_possible_cpus();
	if (stats.ncpus > 0)
		stats.percpu_values = calloc((size_t)stats.ncpus, sizeof(*stats.percpu_values));

	/* Open the event buffers before any probe can fire. */
	rb = ring_buffer__new(bpf_map__fd(obj->maps.rb), on_tls_record, NULL, NULL);
	pb = perf_buffer__new(bpf_map__fd(obj->maps.ev_perf), 64, on_prop_event,
			      handle_prop_lost, NULL, NULL);
	if (!rb || !pb) {
		err = -errno;
		fprintf(stderr, "error: failed to open event buffers: %d\n", err);
		goto out;
	}

	attach_tls_targets(obj);
	if (tls_targets.count == 0)
		fprintf(stderr, "warning: no TLS probes attached; no model traffic will be seen\n");
	attach_kernel_programs(obj);

	print_session();
	fprintf(stderr, "AGENTLOUPE_READY scope=%s tls_targets=%d net_prop=%s payload=%s\n",
		scope_names[cfg.scope], tls_targets.count, net_prop_names[cfg.net_prop],
		cfg.payload ? "on" : "off");
	report_collector_stats(&stats, true);

	err = run_event_loop(rb, pb, &stats);
	r13_flush_idle(0);
	report_collector_stats(&stats, false);
out:
	destroy_links();
	ring_buffer__free(rb);
	perf_buffer__free(pb);
	free(stats.percpu_values);
	agentloupe_bpf__destroy(obj);
	return err ? 1 : 0;
}
