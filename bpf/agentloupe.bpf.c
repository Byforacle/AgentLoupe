// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/* Copyright (c) 2026 The AgentLoupe Authors
 *
 * AgentLoupe kernel side.
 *
 * 1. TLS capture: uprobes on the TLS library's read/write functions copy the
 *    plaintext of each completed call into a ring buffer record.
 * 2. Semantic detection: the first bytes of every record are scanned in the
 *    kernel for LLM/MCP markers; a recognized request opens a causal chain.
 * 3. Label propagation (R1-R14): the chain label follows the thread through
 *    fork, exec, file writes and opens, sockets and fd aliases, and every
 *    propagation step is reported on a perf buffer.
 *
 * TLS capture only accepts threads inside the capture scope chosen by the
 * collector (one PID, one UID, a process tree, or an explicit system-wide
 * opt-in), so labels can only originate from the observed agent.
 */
#include <vmlinux.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "agentloupe.h"

/* TLS records go to a ring buffer; propagation events to a perf buffer. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, TLS_RINGBUF_BYTES);
} rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} ev_perf SEC(".maps");

#include "collector_stats.bpf.h"

#define MAX_ENTRIES 10240
#define ENABLE_R9_PIPE_READ 0

/* ---- Capture scope (set by the collector before load) ---- */

const volatile __u32 scope_mode = SCOPE_NONE;
const volatile __u32 targ_pid = 0;
const volatile __u32 targ_uid = 0;
const volatile __u32 net_prop_mode = NET_PROP_OFF;
/* When false, TLS records carry metadata and semantic fields only. */
const volatile bool copy_payload = true;

/* Thread groups inside a SCOPE_TREE capture. The collector seeds the root;
 * the sched_process_fork hook below adds every descendant process. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u8);
} scope_tgids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u8);
} excluded_pids SEC(".maps");

static __always_inline bool is_excluded_pid(__u32 pid)
{
    return bpf_map_lookup_elem(&excluded_pids, &pid) != NULL;
}

static __always_inline bool in_capture_scope(__u32 tgid, __u32 uid)
{
    if (is_excluded_pid(tgid))
        return false;
    switch (scope_mode) {
    case SCOPE_PID:
        return tgid == targ_pid;
    case SCOPE_UID:
        return uid == targ_uid;
    case SCOPE_TREE:
        return bpf_map_lookup_elem(&scope_tgids, &tgid) != NULL;
    case SCOPE_SYSTEM:
        return true;
    default:
        return false;
    }
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(scope_track_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 parent_tgid = BPF_CORE_READ(parent, tgid);
    __u32 child_tgid = BPF_CORE_READ(child, tgid);
    __u8 one = 1;

    if (child_tgid == parent_tgid)
        return 0;   /* a new thread, not a new process */
    if (!bpf_map_lookup_elem(&scope_tgids, &parent_tgid))
        return 0;
    bpf_map_update_elem(&scope_tgids, &child_tgid, &one, BPF_ANY);
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(scope_track_exit, struct task_struct *task)
{
    __u32 tgid = BPF_CORE_READ(task, tgid);

    /* Forget a process only when its last thread (the leader) exits, so a
     * recycled PID never inherits the scope. */
    if (BPF_CORE_READ(task, pid) != tgid)
        return 0;
    bpf_map_delete_elem(&scope_tgids, &tgid);
    return 0;
}

/* ---- Label propagation maps (R1-R7) ---- */

/* Thread tag map: key={pid,tid}, value=stag.
 * R1 writes two keys: {pid,ssl_tid} (exact) and {pid,pid} (process-wide fallback).
 * This solves the libuv thread gap: SSL detection on thread A,
 * write syscall on libuv-worker thread B — both under same PID. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct thash);
    __type(value, struct stag);
} thread_tag SEC(".maps");

struct ssl_tag_key {
    __u32 pid;
    __u32 _pad;   /* explicit so key initializers zero it: map keys compare all bytes */
    __u64 ssl;
};

/* Per-(process, SSL*) stream tag.  This keeps concurrent Claude requests on
 * one HTTP worker thread separate while retaining the process-wide tag for
 * propagation rules. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct ssl_tag_key);
    __type(value, struct stag);
} ssl_tag SEC(".maps");

/* Inode label map: key={ino,slot}, value=stag.
 * R4 writes tags here at write() kretprobe.
 * 3 slots per inode: slot 0 = TOOL_CALL priority, slot 1-2 = others. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct ikey);
    __type(value, struct stag);
} inode_label SEC(".maps");

/* Socket label map: key={pid,fd}, value=stag.
 * R5 writes tags here at connect() kretprobe. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct skey);
    __type(value, struct stag);
} socket_label SEC(".maps");

/* ---- per-process state + global chain/event counters ---- */

/* chain_ctr: single-cell global monotonic chain id counter.
 * Allocated on each PROMPT state-transition in detect_semantics. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} chain_ctr SEC(".maps");

/* event_id_ctr: single-cell global monotonic event counter. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} event_id_ctr SEC(".maps");

/* ssl_stream_carry: per-(pid,tid) tail buffer of previous SSL_read chunk.
 * Lets cross-chunk markers (toolu_xxx) be detected when an SSE chunk splits
 * the literal mid-string. CARRY_LEN > longest ID search literal length. */
#define CARRY_LEN 96
struct ssl_carry {
    __u8  buf[CARRY_LEN];
    __u32 len;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct thash);
    __type(value, struct ssl_carry);
} ssl_stream_carry SEC(".maps");

/* ---- prop_evt clear helper ----
 * After struct prop_evt grew past ~1400 B, `__builtin_memset(&pe, 0, sizeof(pe))`
 * triggers clang BPF backend's libc-memset call which is not supported.
 * pe_clear() zeroes every scalar field and the first byte of each string array,
 * which is sufficient because (a) the user-space JSON printer treats first-byte
 * NUL as empty-string for all variable-width fields and (b) callers either
 * explicitly memcpy full-length string arrays (TOOL_ID_LEN/MSG_ID_LEN/etc) or
 * use bpf_probe_read_*_str which null-terminates the result. */
static __always_inline void pe_clear(struct prop_evt *pe)
{
    pe->ts = 0;
    pe->rule = 0; pe->cls = 0; pe->ttl_cat = 0;
    pe->pid = 0; pe->tid = 0; pe->ppid = 0; pe->ptid = 0;
    pe->role = 0; pe->tc = 0; pe->cnt = 0; pe->jr = 0;
    pe->mcp = 0; pe->tu = 0; pe->sr = 0; pe->_pad[0] = 0;
    pe->comm[0] = 0;
    pe->fd = -1; pe->ino = 0; pe->igen = 0;
    pe->fpath[0] = 0; pe->wbuf[0] = 0; pe->wcap = 0;
    pe->inode_cls = 0; pe->inode_ttl = 0;
    pe->argv_buf[0] = 0; pe->argv_len = 0;
    pe->event_id = 0; pe->chain_id = 0; pe->tool_active_mask = 0;
    pe->tool_ids[0][0] = 0; pe->tool_ids[1][0] = 0;
    pe->tool_ids[2][0] = 0; pe->tool_ids[3][0] = 0;
    pe->msg_id[0] = 0; pe->req_id[0] = 0;
    pe->traceparent[0] = 0;
    pe->det_pid = 0;
    pe->sock_ptr = 0; pe->netns = 0; pe->family = 0; pe->proto = 0;
    pe->net_dir = 0; pe->payload_sampled = 0; pe->net_ret = 0; pe->net_bytes = 0;
    pe->saddr4 = 0; pe->daddr4 = 0; pe->sport = 0; pe->dport = 0;
    pe->saddr6[0] = 0; pe->daddr6[0] = 0;
    pe->src_fd = -1; pe->dst_fd = -1;
    pe->related_chain_id = 0; pe->related_det_pid = 0;
    pe->propagated = 0; pe->relation = R8_REL_NONE;
}

/* Copy correlation fields from a source stag into a prop_evt.
 * Safe to pass tag==NULL — in that case pe's ID fields stay whatever
 * pe_clear() left them (first byte zero). */
static __always_inline void pe_copy_ids(struct prop_evt *pe, struct stag *tag)
{
    if (!tag) return;
    pe->tool_active_mask = tag->tool_active_mask;
    pe->chain_id = tag->chain_id;
    pe->det_pid = tag->det_pid;
    __builtin_memcpy(pe->tool_ids,    tag->tool_ids,    sizeof(pe->tool_ids));
    __builtin_memcpy(pe->msg_id,      tag->msg_id,      MSG_ID_LEN);
    __builtin_memcpy(pe->req_id,      tag->req_id,      REQID_LEN);
    __builtin_memcpy(pe->traceparent, tag->traceparent, TRACE_LEN);
}

/* Atomically allocate the next global event_id. */
static __always_inline void pe_stamp_event_id(struct prop_evt *pe)
{
    __u32 k0 = 0;
    __u64 *c = bpf_map_lookup_elem(&event_id_ctr, &k0);
    if (c) pe->event_id = __sync_fetch_and_add(c, 1);
}

static __always_inline void pe_fill_current_parent(struct prop_evt *pe)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) return;
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    if (!parent) return;
    pe->ppid = BPF_CORE_READ(parent, tgid);
    pe->ptid = BPF_CORE_READ(parent, pid);
}

static const char r8_openclaw_agents_lit[] = ".openclaw/agents/";
static const char r8_openclaw_sessions_lit[] = ".openclaw/sessions/";
static const char r8_openclaw_codex_sessions_lit[] = ".openclaw/codex-home/sessions/";
static const char r8_openclaw_tui_lit[] = ".openclaw/tui/";
static const char r8_sessions_dir_lit[] = "/sessions/";

#define R8_OPENCLAW_AGENTS_LEN        (sizeof(r8_openclaw_agents_lit) - 1)
#define R8_OPENCLAW_SESSIONS_LEN      (sizeof(r8_openclaw_sessions_lit) - 1)
#define R8_OPENCLAW_CODEX_SESS_LEN    (sizeof(r8_openclaw_codex_sessions_lit) - 1)
#define R8_OPENCLAW_TUI_LEN           (sizeof(r8_openclaw_tui_lit) - 1)
#define R8_SESSIONS_DIR_LEN           (sizeof(r8_sessions_dir_lit) - 1)

static __always_inline int r8_path_has_openclaw_agents(const __u8 *path)
{
    for (int i = 0; i <= FPATH_LEN - R8_OPENCLAW_AGENTS_LEN; i++) {
        if (path[i] == 0) return 0;
        if (bpf_strncmp((char *)(path + i), R8_OPENCLAW_AGENTS_LEN,
                        r8_openclaw_agents_lit) == 0)
            return 1;
    }
    return 0;
}

static __always_inline int r8_path_has_openclaw_sessions(const __u8 *path)
{
    for (int i = 0; i <= FPATH_LEN - R8_OPENCLAW_SESSIONS_LEN; i++) {
        if (path[i] == 0) return 0;
        if (bpf_strncmp((char *)(path + i), R8_OPENCLAW_SESSIONS_LEN,
                        r8_openclaw_sessions_lit) == 0)
            return 1;
    }
    return 0;
}

static __always_inline int r8_path_has_openclaw_codex_sessions(const __u8 *path)
{
    for (int i = 0; i <= FPATH_LEN - R8_OPENCLAW_CODEX_SESS_LEN; i++) {
        if (path[i] == 0) return 0;
        if (bpf_strncmp((char *)(path + i), R8_OPENCLAW_CODEX_SESS_LEN,
                        r8_openclaw_codex_sessions_lit) == 0)
            return 1;
    }
    return 0;
}

static __always_inline int r8_path_has_openclaw_tui(const __u8 *path)
{
    for (int i = 0; i <= FPATH_LEN - R8_OPENCLAW_TUI_LEN; i++) {
        if (path[i] == 0) return 0;
        if (bpf_strncmp((char *)(path + i), R8_OPENCLAW_TUI_LEN,
                        r8_openclaw_tui_lit) == 0)
            return 1;
    }
    return 0;
}

static __always_inline int r8_path_has_sessions_dir(const __u8 *path)
{
    for (int i = 0; i <= FPATH_LEN - R8_SESSIONS_DIR_LEN; i++) {
        if (path[i] == 0) return 0;
        if (bpf_strncmp((char *)(path + i), R8_SESSIONS_DIR_LEN,
                        r8_sessions_dir_lit) == 0)
            return 1;
    }
    return 0;
}

static __always_inline int r8_skip_internal_state_path(const __u8 *path)
{
    if (r8_path_has_openclaw_tui(path))
        return 1;
    if (r8_path_has_openclaw_sessions(path))
        return 1;
    if (r8_path_has_openclaw_codex_sessions(path))
        return 1;
    if (r8_path_has_openclaw_agents(path) && r8_path_has_sessions_dir(path))
        return 1;
    return 0;
}

/* ---- Intermediate storage for syscall tracking ---- */

/* fd_arg: stores write syscall fd + buf_ptr between entry and return probes */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct fd_arg);
} fd_args SEC(".maps");

/* fd_paths: (pid<<16)|fd → pathname, populated by openat tracking */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, struct fpk);
    __type(value, struct fd_path_entry);
} fd_paths SEC(".maps");

/* openat_args: stores pathname pointer between openat entry and return */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct openat_arg);
} openat_args SEC(".maps");

/* connect_args: stores fd between connect entry and return (R5) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct connect_arg);
} connect_args SEC(".maps");

/* Stable socket labels keyed by struct sock identity. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct sock_key);
    __type(value, struct stag);
} sock_label SEC(".maps");

/* Directional flow labels bridge tag propagation across process boundaries.
 * When a tagged client connects/sends, we write both directions of its 5-tuple.
 * A server-side accepted socket can then recover the same tag on accept/recv. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct flow_key);
    __type(value, struct stag);
} flow_label SEC(".maps");

/* Per-process fd aliases to socket identities. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, struct skey);
    __type(value, struct fd_sock_entry);
} fd_sock_alias SEC(".maps");

/* Network syscall args saved between entry/exit. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct net_arg);
} net_args SEC(".maps");

/* dup2/dup3/fcntl explicit newfd args saved between entry/exit. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct dup_arg);
} dup_args SEC(".maps");

/* execve_args: stores executable pathname pointer between execve entry and return (R6) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct openat_arg);  /* reuse openat_arg for pathname_ptr */
} execve_args SEC(".maps");

/* rd_args: stores read/pread fd + buf_ptr between entry and return (R9) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct fd_arg);
} rd_args SEC(".maps");

/* ---- Semantic detection: marker strings + scratch buffers ---- */

/* Marker patterns: must be static const → .rodata for bpf_strncmp R3 */
static const char marker_role[]     = "\"role\":";
static const char marker_tc[]      = "\"tool_calls\":";
static const char marker_cnt[]     = "\"content\":";
static const char marker_jr[]      = "\"jsonrpc\"";
static const char marker_mcp[]     = "\"method\"";
static const char marker_tu[]      = "\"type\":\"tool_use";
static const char marker_sr[]      = "\"stop_reason\":";
static const char marker_post_messages[] = "POST /v1/messages";
static const char marker_chat_path[] = "chat/completions";

#define MR_LEN 7
#define MT_LEN 13
#define MC_LEN 10
#define MJ_LEN 9
#define MM_LEN 8
#define MU_LEN 16
#define MS_LEN 14
#define POST_MESSAGES_LEN (sizeof(marker_post_messages) - 1)
#define CHAT_PATH_LEN     (sizeof(marker_chat_path) - 1)

/* ---- ID extract marker literals ---- */
/* Each callback finds the literal and copies the trailing value into id_scratch.
 * Trailing terminators: '"' for JSON values, '\r' for HTTP headers. */
static const char marker_id_toolu[] = "\"id\":\"toolu_";   /* 12B */
static const char marker_id_msg[]   = "\"id\":\"msg_";     /* 10B */
static const char marker_x_reqid[]  = "x-request-id: ";    /* 14B */
static const char marker_tracepar[] = "traceparent: ";     /* 13B */
#define MID_TOOLU_LEN 12
#define MID_MSG_LEN   10
#define MID_REQID_LEN 14
#define MID_TRACE_LEN 13
/* "\"id\":\"" prefix length to skip before the value starts */
#define ID_VALUE_OFFSET 6

/* Percpu scratch buffer for prefix scan */
struct sbv { __u8 b[SL_PLUS]; };

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sbv);
} sba SEC(".maps");

/* Percpu scratch for prop_evt (too large for BPF stack) */
struct pe_wrapper { struct prop_evt pe; };

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct pe_wrapper);
} pe_scratch SEC(".maps");

/* Percpu scratch for stag copies (avoid stack allocation) */
struct stag_wrapper { struct stag s; };

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct stag_wrapper);
} stag_scratch SEC(".maps");

/* Percpu metadata accumulator for marker detection results */
struct mdv {
    __u32 cs;
    __u16 line_end;
    __u8 role, tc, cnt, jr, mcp, tu, sr;
    __u8 chat_path;
};
struct mdv_wrapper { struct mdv v; };

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct mdv_wrapper);
} mdv_map SEC(".maps");

/* ---- per-CPU scratch for extracted IDs ---- */
struct id_scratch {
    __u8  tool_id_count;                            /* 0..TOOL_SLOTS */
    __u8  _pad[3];
    __u8  pending_tools[TOOL_SLOTS][TOOL_ID_LEN];   /* extracted tool_use IDs */
    __u8  msg_id[MSG_ID_LEN];                       /* last "id":"msg_..." seen */
    __u8  req_id[REQID_LEN];                        /* last x-request-id: value */
    __u8  traceparent[TRACE_LEN];                   /* last traceparent: value */
};
struct id_scratch_wrapper { struct id_scratch v; };
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct id_scratch_wrapper);
} id_scratch_map SEC(".maps");

/* ---- Network propagation helpers (R5/R11/R12/R13/R14) ---- */

static __always_inline struct stag *lookup_tag(u32 pid, u32 tid);

static __always_inline void skey_clear(struct sock_key *sk)
{
    /* Used as a map key: every byte, IPv6 arrays and padding included, must be set. */
    __builtin_memset(sk, 0, sizeof(*sk));
}

static __always_inline int stag_ttl_expired(struct stag *tag)
{
    if (!tag)
        return 1;
    if (tag->ttl_cat == 0) {
        __u64 now = bpf_ktime_get_ns();
        if (now - tag->ts > TTL_SHORT_NS)
            return 1;
    }
    return 0;
}

static __always_inline int ipv6_addr_nonzero(const __u8 addr[16])
{
    int nonzero = 0;
#pragma unroll
    for (int i = 0; i < 16; i++) {
        if (addr[i] != 0)
            nonzero = 1;
    }
    return nonzero;
}

static __always_inline int flow_key_from_sock(struct sock_key *sk,
                                              struct flow_key *fk,
                                              int reverse)
{
    if (!sk || !fk || !sk->family || !sk->proto || !sk->sport || !sk->dport)
        return 0;

    __builtin_memset(fk, 0, sizeof(*fk));
    fk->netns = sk->netns;
    fk->family = sk->family;
    fk->proto = sk->proto;

    if (sk->family == 2) { /* AF_INET */
        if (!sk->saddr4 || !sk->daddr4)
            return 0;
        fk->saddr4 = reverse ? sk->daddr4 : sk->saddr4;
        fk->daddr4 = reverse ? sk->saddr4 : sk->daddr4;
    } else if (sk->family == 10) { /* AF_INET6 */
        if (!ipv6_addr_nonzero(sk->saddr6) || !ipv6_addr_nonzero(sk->daddr6))
            return 0;
        if (reverse) {
            __builtin_memcpy(fk->saddr6, sk->daddr6, sizeof(fk->saddr6));
            __builtin_memcpy(fk->daddr6, sk->saddr6, sizeof(fk->daddr6));
        } else {
            __builtin_memcpy(fk->saddr6, sk->saddr6, sizeof(fk->saddr6));
            __builtin_memcpy(fk->daddr6, sk->daddr6, sizeof(fk->daddr6));
        }
    } else {
        return 0;
    }

    fk->sport = reverse ? sk->dport : sk->sport;
    fk->dport = reverse ? sk->sport : sk->dport;
    return 1;
}

static __always_inline void write_flow_label(struct sock_key *sk, struct stag *tag)
{
    if (!sk || !tag)
        return;

    struct flow_key fk = {};
    if (flow_key_from_sock(sk, &fk, 0))
        bpf_map_update_elem(&flow_label, &fk, tag, BPF_ANY);
    if (flow_key_from_sock(sk, &fk, 1))
        bpf_map_update_elem(&flow_label, &fk, tag, BPF_ANY);
}

static __always_inline struct stag *lookup_flow_label(struct sock_key *sk)
{
    struct flow_key fk = {};
    if (!flow_key_from_sock(sk, &fk, 0))
        return 0;

    struct stag *tag = bpf_map_lookup_elem(&flow_label, &fk);
    if (!tag)
        return 0;
    if (stag_ttl_expired(tag)) {
        bpf_map_delete_elem(&flow_label, &fk);
        return 0;
    }
    return tag;
}

static __always_inline void pe_copy_net(struct prop_evt *pe, struct sock_key *sk,
                                        __u8 dir, __s32 fd, __s32 src_fd,
                                        __s32 dst_fd, __s32 ret, __u32 bytes)
{
    if (!sk) return;
    pe->fd = fd;
    pe->sock_ptr = sk->sk_ptr;
    pe->netns = sk->netns;
    pe->family = sk->family;
    pe->proto = sk->proto;
    pe->net_dir = dir;
    pe->payload_sampled = 0;
    pe->net_ret = ret;
    pe->net_bytes = bytes;
    pe->saddr4 = sk->saddr4;
    pe->daddr4 = sk->daddr4;
    pe->sport = sk->sport;
    pe->dport = sk->dport;
    __builtin_memcpy(pe->saddr6, sk->saddr6, sizeof(pe->saddr6));
    __builtin_memcpy(pe->daddr6, sk->daddr6, sizeof(pe->daddr6));
    pe->src_fd = src_fd;
    pe->dst_fd = dst_fd;
}

static __always_inline struct file *resolve_fd_file(__s32 fd)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) return 0;

    struct files_struct *files = BPF_CORE_READ(task, files);
    if (!files) return 0;

    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt) return 0;

    unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
    if ((unsigned int)fd >= max_fds) return 0;

    struct file **fd_array = BPF_CORE_READ(fdt, fd);
    if (!fd_array) return 0;

    struct file *file = 0;
    bpf_core_read(&file, sizeof(file), fd_array + fd);
    return file;
}

static __always_inline int resolve_fd_sock_key(__s32 fd, struct sock_key *out)
{
    skey_clear(out);
    struct file *file = resolve_fd_file(fd);
    if (!file) return 0;

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return 0;
    __u16 mode = BPF_CORE_READ(inode, i_mode);
    if ((mode & 0xF000) != 0xC000)
        return 0;

    struct socket *sock = (struct socket *)BPF_CORE_READ(file, private_data);
    if (!sock) return 0;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk) return 0;

    out->sk_ptr = (__u64)sk;
    out->family = BPF_CORE_READ(sk, __sk_common.skc_family);
    out->proto = BPF_CORE_READ(sk, sk_protocol);

    struct net *net = BPF_CORE_READ(sk, __sk_common.skc_net.net);
    if (net)
        out->netns = BPF_CORE_READ(net, ns.inum);

    if (out->family == 2) { /* AF_INET */
        out->saddr4 = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        out->daddr4 = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    } else if (out->family == 10) { /* AF_INET6 */
        struct in6_addr s6 = BPF_CORE_READ(sk, __sk_common.skc_v6_rcv_saddr);
        struct in6_addr d6 = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
        __builtin_memcpy(out->saddr6, &s6, sizeof(out->saddr6));
        __builtin_memcpy(out->daddr6, &d6, sizeof(out->daddr6));
    }

    struct inet_sock *inet = (struct inet_sock *)sk;
    out->sport = BPF_CORE_READ(inet, inet_sport);
    out->dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
    if (out->sport)
        out->sport = bpf_ntohs(out->sport);
    if (out->dport)
        out->dport = bpf_ntohs(out->dport);

    return 1;
}

static __always_inline int read_connect_user_sockaddr(const struct sockaddr *addr,
                                                      struct sock_key *out)
{
    if (!addr || !out)
        return 0;
    __u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), &addr->sa_family) < 0)
        return 0;
    if (family == 2) { /* AF_INET */
        struct sockaddr_in sin = {};
        if (bpf_probe_read_user(&sin, sizeof(sin), addr) < 0)
            return 0;
        out->family = family;
        out->proto = 6;
        out->daddr4 = sin.sin_addr.s_addr;
        out->dport = bpf_ntohs(sin.sin_port);
        return 1;
    }
    if (family == 10) { /* AF_INET6 */
        struct sockaddr_in6 sin6 = {};
        if (bpf_probe_read_user(&sin6, sizeof(sin6), addr) < 0)
            return 0;
        out->family = family;
        out->proto = 6;
        __builtin_memcpy(out->daddr6, &sin6.sin6_addr, sizeof(out->daddr6));
        out->dport = bpf_ntohs(sin6.sin6_port);
        return 1;
    }
    out->family = family;
    return 1;
}

static __always_inline void update_fd_sock_alias(__u32 pid, __s32 fd, struct sock_key *sk)
{
    if (!sk || !sk->sk_ptr || fd < 0) return;
    struct skey fk = { .pid = pid, .fd = fd };
    struct fd_sock_entry ent = {};
    ent.sk = *sk;
    bpf_map_update_elem(&fd_sock_alias, &fk, &ent, BPF_ANY);
}

static __always_inline int get_fd_sock_key(__u32 pid, __s32 fd, struct sock_key *out)
{
    if (fd < 0) return 0;
    if (resolve_fd_sock_key(fd, out)) {
        update_fd_sock_alias(pid, fd, out);
        return 1;
    }
    struct skey fk = { .pid = pid, .fd = fd };
    struct fd_sock_entry *ent = bpf_map_lookup_elem(&fd_sock_alias, &fk);
    if (!ent) return 0;
    *out = ent->sk;
    return out->sk_ptr != 0;
}

static __always_inline void write_sock_label(struct sock_key *sk, struct stag *tag)
{
    if (!sk || !sk->sk_ptr || !tag) return;
    __u32 k0 = 0;
    struct stag_wrapper *sw = bpf_map_lookup_elem(&stag_scratch, &k0);
    if (!sw) return;
    __builtin_memset(&sw->s, 0, sizeof(sw->s));
    sw->s = *tag;
    sw->s.ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&sock_label, sk, &sw->s, BPF_ANY);
    write_flow_label(sk, &sw->s);
}

static __always_inline int tag_can_replace(struct stag *src, struct stag *cur)
{
    if (!src)
        return 0;
    if (!cur)
        return 1;
    if (src->det_pid != cur->det_pid)
        return 0;
    if (src->chain_id < cur->chain_id)
        return 0;
    if (src->chain_id == cur->chain_id && src->cls <= cur->cls)
        return 0;
    return 1;
}

static __always_inline int net_tag_can_replace(struct stag *src, struct stag *cur)
{
    if (!src)
        return 0;
    if (!cur)
        return 1;
    if (stag_ttl_expired(cur))
        return 1;
    if (src->chain_id < cur->chain_id)
        return 0;
    if (src->chain_id == cur->chain_id && src->cls <= cur->cls)
        return 0;
    return 1;
}

static __always_inline int attach_sock_tag_to_thread(__u32 pid, __u32 tid, struct stag *src)
{
    if (!src) return 0;
    struct thash exact = { .pid = pid, .tid = tid };
    struct stag *exact_tag = lookup_tag(pid, tid);
    if (!net_tag_can_replace(src, exact_tag))
        return 0;
    bpf_map_update_elem(&thread_tag, &exact, src, BPF_ANY);

    struct thash pw_key = { .pid = pid, .tid = pid };
    struct stag *pw_tag = bpf_map_lookup_elem(&thread_tag, &pw_key);
    if (net_tag_can_replace(src, pw_tag))
        bpf_map_update_elem(&thread_tag, &pw_key, src, BPF_ANY);
    return 1;
}

static __always_inline int traceparent_differs(struct id_scratch *ids, struct stag *ex_tag)
{
    if (!ids || !ex_tag || !ids->traceparent[0])
        return 0;
    if (!ex_tag->traceparent[0])
        return 1;
    int diff = 0;
#pragma unroll
    for (int i = 0; i < TRACE_LEN; i++) {
        if (ids->traceparent[i] != ex_tag->traceparent[i])
            diff = 1;
    }
    return diff;
}

static __always_inline void fill_prop_from_tag(struct prop_evt *pe, struct stag *tag,
                                               __u32 pid, __u32 tid, __u8 rule)
{
    pe->ts = bpf_ktime_get_ns();
    pe->rule = rule;
    pe->cls = tag ? tag->cls : SEM_U;
    pe->ttl_cat = tag ? tag->ttl_cat : 0;
    pe->pid = pid;
    pe->tid = tid;
    if (tag) {
        pe->role = tag->role; pe->tc = tag->tc; pe->cnt = tag->cnt;
        pe->jr = tag->jr; pe->mcp = tag->mcp; pe->tu = tag->tu; pe->sr = tag->sr;
        pe_copy_ids(pe, tag);
    }
    bpf_get_current_comm(&pe->comm, sizeof(pe->comm));
}

/* ---- bpf_loop callbacks for marker scanning ---- */

static int find_http_line_end_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !mwp) return 1;
    struct mdv *md = &mwp->v;
    if (i >= md->cs) return 1;
    if (sb->b[i] == '\r' || sb->b[i] == '\n') {
        md->line_end = (__u16)i;
        return 1;
    }
    return 0;
}

static int check_chat_path_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !mwp) return 1;
    struct mdv *md = &mwp->v;
    if (i < 6 || i >= md->line_end) return 0;
    if (i + CHAT_PATH_LEN > md->line_end) return 0;
    /* The path component is slash-delimited; this avoids matching a body
     * value such as "chat/completions" on the first request line. */
    if (sb->b[i - 1] != '/') return 0;
    if (bpf_strncmp((char *)(sb->b + i), CHAT_PATH_LEN, marker_chat_path) == 0) {
        md->chat_path = 1;
        return 1;
    }
    return 0;
}

static int check_role_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !mwp) return 1;
    struct mdv *md = &mwp->v;
    if (i >= md->cs) return 1;
    if (sb->b[i] != '"') return 0;
    if (i + MR_LEN > md->cs) return 0;
    if (bpf_strncmp((char *)(sb->b + i), MR_LEN, marker_role) == 0)
        md->role = 1;
    return 0;
}

static int check_tc_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !mwp) return 1;
    struct mdv *md = &mwp->v;
    if (i >= md->cs) return 1;
    if (sb->b[i] != '"') return 0;
    if (i + MT_LEN > md->cs) return 0;
    if (bpf_strncmp((char *)(sb->b + i), MT_LEN, marker_tc) == 0)
        md->tc = 1;
    return 0;
}

static int check_cnt_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !mwp) return 1;
    struct mdv *md = &mwp->v;
    if (i >= md->cs) return 1;
    if (sb->b[i] != '"') return 0;
    if (i + MC_LEN > md->cs) return 0;
    if (bpf_strncmp((char *)(sb->b + i), MC_LEN, marker_cnt) == 0)
        md->cnt = 1;
    return 0;
}

static int check_jr_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !mwp) return 1;
    struct mdv *md = &mwp->v;
    if (i >= md->cs) return 1;
    if (sb->b[i] != '"') return 0;
    if (i + MJ_LEN > md->cs) return 0;
    if (bpf_strncmp((char *)(sb->b + i), MJ_LEN, marker_jr) == 0)
        md->jr = 1;
    return 0;
}

static int check_mcp_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !mwp) return 1;
    struct mdv *md = &mwp->v;
    if (i >= md->cs) return 1;
    if (sb->b[i] != '"') return 0;
    if (i + MM_LEN > md->cs) return 0;
    if (bpf_strncmp((char *)(sb->b + i), MM_LEN, marker_mcp) == 0)
        md->mcp = 1;
    return 0;
}

static int check_tu_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !mwp) return 1;
    struct mdv *md = &mwp->v;
    if (i >= md->cs) return 1;
    if (sb->b[i] != '"') return 0;
    if (i + MU_LEN > md->cs) return 0;
    if (bpf_strncmp((char *)(sb->b + i), MU_LEN, marker_tu) == 0)
        md->tu = 1;
    return 0;
}

static int check_sr_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !mwp) return 1;
    struct mdv *md = &mwp->v;
    if (i >= md->cs) return 1;
    if (sb->b[i] != '"') return 0;
    if (i + MS_LEN > md->cs) return 0;
    if (bpf_strncmp((char *)(sb->b + i), MS_LEN, marker_sr) == 0)
        md->sr = 1;
    return 0;
}

/* ---- ID extract callbacks ----
 * Each scans sb->b for a literal marker, then copies the trailing value into
 * id_scratch.  Returns 0 to keep scanning, 1 to stop.
 * extract_toolu_cb may match multiple times (one response can contain >1
 * tool_use blocks); the others stop at first hit. */

static int extract_toolu_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct id_scratch_wrapper *iw = bpf_map_lookup_elem(&id_scratch_map, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !iw || !mwp) return 1;
    struct id_scratch *ids = &iw->v;
    struct mdv *md = &mwp->v;
    if (i + MID_TOOLU_LEN > md->cs) return 0;
    if (sb->b[i] != '"') return 0;
    if (bpf_strncmp((char *)(sb->b + i), MID_TOOLU_LEN, marker_id_toolu) != 0)
        return 0;
    __u8 slot = ids->tool_id_count;
    if (slot >= TOOL_SLOTS) return 1;
    slot &= (TOOL_SLOTS - 1);
    __u32 start = i + ID_VALUE_OFFSET;
    __u32 written = 0;
    #pragma unroll
    for (int j = 0; j < TOOL_ID_LEN - 1; j++) {
        __u32 idx = (start + j) & (SL - 1);
        __u8 c = sb->b[idx];
        if (c == '"' || c == 0) break;
        ids->pending_tools[slot][j] = c;
        written = j + 1;
    }
    ids->pending_tools[slot][written & (TOOL_ID_LEN - 1)] = 0;
    if (written > 0)
        ids->tool_id_count = slot + 1;
    return 0;  /* keep scanning for next tool_use block */
}

static int extract_msg_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct id_scratch_wrapper *iw = bpf_map_lookup_elem(&id_scratch_map, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !iw || !mwp) return 1;
    struct id_scratch *ids = &iw->v;
    struct mdv *md = &mwp->v;
    if (ids->msg_id[0] != 0) return 1;  /* already captured */
    if (i + MID_MSG_LEN > md->cs) return 0;
    if (sb->b[i] != '"') return 0;
    if (bpf_strncmp((char *)(sb->b + i), MID_MSG_LEN, marker_id_msg) != 0)
        return 0;
    __u32 start = i + ID_VALUE_OFFSET;
    #pragma unroll
    for (int j = 0; j < MSG_ID_LEN - 1; j++) {
        __u32 idx = (start + j) & (SL - 1);
        __u8 c = sb->b[idx];
        if (c == '"' || c == 0) {
            ids->msg_id[j] = 0;
            return 1;
        }
        ids->msg_id[j] = c;
    }
    ids->msg_id[MSG_ID_LEN - 1] = 0;
    return 1;
}

static int extract_reqid_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct id_scratch_wrapper *iw = bpf_map_lookup_elem(&id_scratch_map, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !iw || !mwp) return 1;
    struct id_scratch *ids = &iw->v;
    struct mdv *md = &mwp->v;
    if (ids->req_id[0] != 0) return 1;
    if (i + MID_REQID_LEN > md->cs) return 0;
    if (sb->b[i] != 'x') return 0;
    if (bpf_strncmp((char *)(sb->b + i), MID_REQID_LEN, marker_x_reqid) != 0)
        return 0;
    __u32 start = i + MID_REQID_LEN;
    #pragma unroll
    for (int j = 0; j < REQID_LEN - 1; j++) {
        __u32 idx = (start + j) & (SL - 1);
        __u8 c = sb->b[idx];
        if (c == '\r' || c == '\n' || c == 0) {
            ids->req_id[j] = 0;
            return 1;
        }
        ids->req_id[j] = c;
    }
    ids->req_id[REQID_LEN - 1] = 0;
    return 1;
}

static int extract_trace_cb(__u32 i, void *ctx)
{
    i &= (SL - 1);
    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct id_scratch_wrapper *iw = bpf_map_lookup_elem(&id_scratch_map, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    if (!sb || !iw || !mwp) return 1;
    struct id_scratch *ids = &iw->v;
    struct mdv *md = &mwp->v;
    if (ids->traceparent[0] != 0) return 1;
    if (i + MID_TRACE_LEN > md->cs) return 0;
    if (sb->b[i] != 't') return 0;
    if (bpf_strncmp((char *)(sb->b + i), MID_TRACE_LEN, marker_tracepar) != 0)
        return 0;
    __u32 start = i + MID_TRACE_LEN;
    #pragma unroll
    for (int j = 0; j < TRACE_LEN - 1; j++) {
        __u32 idx = (start + j) & (SL - 1);
        __u8 c = sb->b[idx];
        if (c == '\r' || c == '\n' || c == 0) {
            ids->traceparent[j] = 0;
            return 1;
        }
        ids->traceparent[j] = c;
    }
    ids->traceparent[TRACE_LEN - 1] = 0;
    return 1;
}

/* ---- Tag lookup helper (with TTL check and process-wide fallback) ---- */

/* Lookup tag by {pid,tid}, fallback to {pid,pid} if not found.
 * Returns pointer to stag if found and not expired, NULL otherwise.
 * Deletes expired entries (R7). */
static __always_inline struct stag *lookup_tag(u32 pid, u32 tid)
{
    if (is_excluded_pid(pid))
        return NULL;

    struct thash tk = { .pid = pid, .tid = tid };
    struct stag *tag = bpf_map_lookup_elem(&thread_tag, &tk);

    if (!tag) {
        /* Process-wide fallback: try {pid, pid} */
        tk.tid = pid;
        tag = bpf_map_lookup_elem(&thread_tag, &tk);
    }

    if (!tag)
        return NULL;

    /* R7: TTL check */
    if (tag->ttl_cat == 0) {
        /* Short TTL (60s) for PROMPT/RESPONSE */
        u64 now = bpf_ktime_get_ns();
        if (now - tag->ts > TTL_SHORT_NS) {
            /* Expired — delete */
            struct thash del_key = { .pid = pid, .tid = tid };
            bpf_map_delete_elem(&thread_tag, &del_key);
            del_key.tid = pid;
            bpf_map_delete_elem(&thread_tag, &del_key);
            return NULL;
        }
    }
    /* ttl_cat == 1: TOOL_CALL, no TTL expiry */

    return tag;
}

static __always_inline struct stag *lookup_ssl_tag(__u32 pid, __u64 ssl)
{
    if (!ssl || is_excluded_pid(pid))
        return NULL;

    struct ssl_tag_key key = { .pid = pid, .ssl = ssl };
    struct stag *tag = bpf_map_lookup_elem(&ssl_tag, &key);
    if (!tag)
        return NULL;

    if (tag->ttl_cat == 0) {
        __u64 now = bpf_ktime_get_ns();
        if (now - tag->ts > TTL_SHORT_NS) {
            bpf_map_delete_elem(&ssl_tag, &key);
            return NULL;
        }
    }
    return tag;
}

static __always_inline void save_ssl_tag(__u32 pid, __u64 ssl, struct stag *tag)
{
    if (!ssl || !tag || is_excluded_pid(pid))
        return;
    struct ssl_tag_key key = { .pid = pid, .ssl = ssl };
    bpf_map_update_elem(&ssl_tag, &key, tag, BPF_ANY);
}

static __always_inline void copy_tag_to_data(struct tls_record *data,
                                              struct stag *tag)
{
    if (!data || !tag)
        return;
    data->tool_active_mask = tag->tool_active_mask;
    data->chain_id = tag->chain_id;
    __builtin_memcpy(data->tool_ids, tag->tool_ids, sizeof(data->tool_ids));
    __builtin_memcpy(data->msg_id, tag->msg_id, MSG_ID_LEN);
    __builtin_memcpy(data->req_id, tag->req_id, REQID_LEN);
    __builtin_memcpy(data->traceparent, tag->traceparent, TRACE_LEN);
}

/* ---- R1: Detection + tag creation ---- */

static __always_inline __u8 detect_semantics(struct pt_regs *ctx,
                                              __u64 bufp, int len, int rw,
                                              __u64 ssl_ptr,
                                              struct tls_record *data)
{
    if (len <= 0 || bufp == 0)
        return SEM_U;

    __u32 k0 = 0;
    struct sbv *sb = bpf_map_lookup_elem(&sba, &k0);
    struct mdv_wrapper *mwp = bpf_map_lookup_elem(&mdv_map, &k0);
    struct id_scratch_wrapper *iw = bpf_map_lookup_elem(&id_scratch_map, &k0);
    if (!sb || !mwp || !iw)
        return SEM_U;

    /* ---- carry-prepend disabled in this iteration ----
     * The verifier rejected (carry_len + to_read) ≤ SL_PLUS bookkeeping;
     * keeping carry for the *save* side only.  In practice the toolu_id /
     * msg_id literals show up in single chunks (a typical tool_use chunk carries
     * the entire "toolu_tool-..." in a 192-byte chunk).  Cross-chunk
     * boundary literals will be revisited in a follow-up with two-pass
     * extraction. */
    __u32 carry_len = 0;
    struct thash carry_key = { .pid = data->pid, .tid = data->tid };
    (void)carry_key;

    /* Read only the bytes that belong to this SSL call.  Reading a fixed
     * SL_PLUS prefix past a short Bun buffer can cross an unmapped page and
     * turn an otherwise valid tool_use/stop_reason chunk into SEM_U. */
    __u32 raw_len = (__u32)len;
    /* Mask before the branch so the verifier can prove the helper's size is
     * bounded even though a uretprobe return value is represented as a
     * widened scalar by the x86 PT_REGS_RC macro. */
    __u32 scan_len = raw_len & (SL - 1);
    if (raw_len >= SL)
        scan_len = SL;
    if (scan_len == 0)
        return SEM_U;
    long pr = bpf_probe_read_user(sb->b, scan_len, (char *)bufp);
    if (pr != 0)
        return SEM_U;

    __u32 cs = scan_len;

    struct mdv *md = &mwp->v;
    md->cs = cs;
    md->line_end = (__u16)cs;
    md->role = 0; md->tc = 0; md->cnt = 0;
    md->jr = 0; md->mcp = 0; md->tu = 0; md->sr = 0;
    md->chat_path = 0;

    bool post_prefix = rw == 1 && cs >= 5 &&
                       sb->b[0] == 'P' && sb->b[1] == 'O' &&
                       sb->b[2] == 'S' && sb->b[3] == 'T' &&
                       sb->b[4] == ' ';
    if (post_prefix) {
        bpf_loop(SL, find_http_line_end_cb, NULL, 0);
        bpf_loop(SL, check_chat_path_cb, NULL, 0);
    }

    /* Reset id_scratch for this scan. */
    struct id_scratch *ids = &iw->v;
    __builtin_memset(ids, 0, sizeof(*ids));

    bpf_loop(SL, check_role_cb, NULL, 0);
    bpf_loop(SL, check_tc_cb,   NULL, 0);
    bpf_loop(SL, check_cnt_cb,  NULL, 0);
    bpf_loop(SL, check_jr_cb,   NULL, 0);
    bpf_loop(SL, check_mcp_cb,  NULL, 0);
    bpf_loop(SL, check_tu_cb,   NULL, 0);
    bpf_loop(SL, check_sr_cb,   NULL, 0);

    /* extract IDs (toolu may match multiple times) */
    bpf_loop(SL, extract_toolu_cb, NULL, 0);
    bpf_loop(SL, extract_msg_cb,   NULL, 0);
    bpf_loop(SL, extract_reqid_cb, NULL, 0);
    bpf_loop(SL, extract_trace_cb, NULL, 0);

    data->role = md->role; data->tc = md->tc; data->cnt = md->cnt;
    data->jr = md->jr; data->mcp = md->mcp; data->tu = md->tu; data->sr = md->sr;

    __u8 cls;
    if (md->tc || md->tu)
        cls = (rw == 1) ? SEM_P : SEM_T;
    else if (md->jr && md->mcp)
        cls = SEM_MC;
    else if (md->jr)
        cls = SEM_M;
    else if (md->role || md->cnt)
        cls = (rw == 1) ? SEM_P : SEM_R;
    else if (md->sr)
        cls = SEM_R;
    else
        cls = SEM_U;

    /* Save the carry tail for the next SSL_read on this (pid,tid).  We keep
     * the LAST min(cs, CARRY_LEN) bytes of the scan buffer so the next chunk
     * can detect literals that span the boundary. */
    /* Carry-save also disabled in this iteration (paired with carry-prepend
     * above). Re-enable in a follow-up once the verifier-safe two-pass design
     * is in place. */
    (void)0;

    /* Claude/Bun does not send a per-request traceparent.  Restrict the
     * boundary heuristic to Anthropic messages and any vendor-prefixed
     * chat/completions path so unrelated POSTs do not create noisy chains.
     * The /v1/messages prefix intentionally matches ?beta=true variants. */
    bool http_request_start = post_prefix &&
                              ((cs >= POST_MESSAGES_LEN &&
                                bpf_strncmp((char *)sb->b, POST_MESSAGES_LEN,
                                            marker_post_messages) == 0) ||
                               md->chat_path);

    struct stag *stream_tag = lookup_ssl_tag(data->pid, ssl_ptr);

    /* R1+R2: Write/update a tag when semantic data, a request boundary, or
     * extracted IDs are present.  Unknown continuation chunks are stamped
     * from the stream tag below instead of losing their chain_id. */
    if (cls != SEM_U || http_request_start || ids->tool_id_count > 0 || ids->msg_id[0]
                     || ids->req_id[0] || ids->traceparent[0]) {
        struct stag_wrapper *sw = bpf_map_lookup_elem(&stag_scratch, &k0);
        if (!sw) return cls;

        /* Preserve existing IDs by starting from current tag, then overlaying. */
        struct thash exact = { .pid = data->pid, .tid = data->tid };
        struct stag *ex_tag = stream_tag;
        if (!ex_tag)
            ex_tag = bpf_map_lookup_elem(&thread_tag, &exact);
        if (!ex_tag) {
            struct thash pw_key = { .pid = data->pid, .tid = data->pid };
            ex_tag = bpf_map_lookup_elem(&thread_tag, &pw_key);
        }
        __u64 prev_chain_id = 0;
        __u32 prev_det_pid = 0;
        __u8 prev_cls = SEM_U;
        if (ex_tag) {
            prev_chain_id = ex_tag->chain_id;
            prev_det_pid = ex_tag->det_pid;
            prev_cls = ex_tag->cls;
            __builtin_memcpy(&sw->s, ex_tag, sizeof(sw->s));
        } else {
            __builtin_memset(&sw->s, 0, sizeof(sw->s));
        }

        /* Core fields: timestamp + class (priority rule: only upgrade cls) */
        sw->s.ts = bpf_ktime_get_ns();
        if (cls != SEM_U && (!ex_tag || cls >= ex_tag->cls)) {
            sw->s.cls = cls;
            sw->s.ttl_cat = (cls == SEM_T) ? 1 : 0;
            sw->s.role = md->role; sw->s.tc = md->tc; sw->s.cnt = md->cnt;
            sw->s.jr = md->jr; sw->s.mcp = md->mcp; sw->s.tu = md->tu; sw->s.sr = md->sr;
            sw->s.det_pid = data->pid;
        }

        /* Inject new tool_use IDs into the ring.  Up to TOOL_SLOTS new IDs per
         * scan; replace oldest when full. */
        __u32 nt = ids->tool_id_count;
        if (nt > TOOL_SLOTS) nt = TOOL_SLOTS;
        #pragma unroll
        for (int i = 0; i < TOOL_SLOTS; i++) {
            if (i >= nt) break;
            __u8 slot = sw->s.tool_head & (TOOL_SLOTS - 1);
            #pragma unroll
            for (int b = 0; b < TOOL_ID_LEN; b++)
                sw->s.tool_ids[slot][b] = ids->pending_tools[i & (TOOL_SLOTS - 1)][b];
            sw->s.tool_ts[slot] = sw->s.ts;
            sw->s.tool_active_mask |= (1u << slot);
            sw->s.tool_head = (slot + 1) & (TOOL_SLOTS - 1);
        }

        /* chain_id: allocate a new chain for each LLM POST.  The common case
         * has a per-request traceparent in the HTTP headers; when it changes,
         * the new SSL_write is a new POST even if the previous socket label is
         * still PROMPT.  If no traceparent is present, fall back to the older
         * non-PROMPT -> PROMPT transition rule to avoid splitting one POST
         * across multiple SSL_write chunks. */
        int new_prompt_chain = 0;
        if (http_request_start) {
            new_prompt_chain = 1;
        } else if (cls == SEM_P) {
            if (!ex_tag || ex_tag->cls != SEM_P)
                new_prompt_chain = 1;
            else if (traceparent_differs(ids, ex_tag))
                new_prompt_chain = 1;
        }
        if (new_prompt_chain) {
            __u64 *cc = bpf_map_lookup_elem(&chain_ctr, &k0);
            __u64 new_chain = cc ? __sync_fetch_and_add(cc, 1) + 1 : 1;
            sw->s.chain_id = new_chain;
            sw->s.cls = SEM_P;
            sw->s.ttl_cat = 0;
            sw->s.role = md->role; sw->s.tc = md->tc; sw->s.cnt = md->cnt;
            sw->s.jr = md->jr; sw->s.mcp = md->mcp; sw->s.tu = md->tu; sw->s.sr = md->sr;
            sw->s.det_pid = data->pid;
            sw->s.tool_active_mask = 0;
            sw->s.tool_head = 0;
            sw->s.tool_ids[0][0] = 0; sw->s.tool_ids[1][0] = 0;
            sw->s.tool_ids[2][0] = 0; sw->s.tool_ids[3][0] = 0;
            sw->s.msg_id[0] = 0;
            sw->s.req_id[0] = 0;
            sw->s.traceparent[0] = 0;
        } else if (sw->s.chain_id == 0 && ex_tag) {
            sw->s.chain_id = ex_tag->chain_id;
        }

        /* Single-instance IDs: overwrite only when extracted (else keep).
         * This must run after new-chain clearing so the current POST keeps its
         * own traceparent instead of inheriting or blanking it. */
        if (ids->msg_id[0]) __builtin_memcpy(sw->s.msg_id, ids->msg_id, MSG_ID_LEN);
        if (ids->req_id[0]) __builtin_memcpy(sw->s.req_id, ids->req_id, REQID_LEN);
        if (ids->traceparent[0]) __builtin_memcpy(sw->s.traceparent, ids->traceparent, TRACE_LEN);

        /* A streaming response can contain hundreds of classified SSL_read
         * chunks. Refresh the tag on every chunk, but emit R1 only when this
         * chain first enters a stronger semantic class (or starts a new
         * prompt chain). */
        int emit_r1 = cls != SEM_U &&
                      (new_prompt_chain || !ex_tag ||
                       sw->s.chain_id != prev_chain_id || cls > prev_cls);

        /* Write to both keys (exact and process-wide). */
        bpf_map_update_elem(&thread_tag, &exact, &sw->s, BPF_ANY);
        struct thash pw = { .pid = data->pid, .tid = data->pid };
        bpf_map_update_elem(&thread_tag, &pw, &sw->s, BPF_ANY);
        save_ssl_tag(data->pid, ssl_ptr, &sw->s);

        /* Stamp probe_SSL_data_t with the same IDs so the ringbuf event carries them too. */
        data->tool_active_mask = sw->s.tool_active_mask;
        data->chain_id = sw->s.chain_id;
        __u64 *ctr = bpf_map_lookup_elem(&event_id_ctr, &k0);
        if (ctr) data->event_id = __sync_fetch_and_add(ctr, 1);
        __builtin_memcpy(data->tool_ids, sw->s.tool_ids, sizeof(data->tool_ids));
        __builtin_memcpy(data->msg_id,   sw->s.msg_id,   MSG_ID_LEN);
        __builtin_memcpy(data->req_id,   sw->s.req_id,   REQID_LEN);
        __builtin_memcpy(data->traceparent, sw->s.traceparent, TRACE_LEN);

        /* Emit one R1 event per chain/class transition. */
        if (emit_r1) {
            struct pe_wrapper *pw2 = bpf_map_lookup_elem(&pe_scratch, &k0);
            if (!pw2) return cls;
            pe_clear(&pw2->pe);
            pw2->pe.ts = sw->s.ts;
            pw2->pe.rule = PROP_R1;
            pw2->pe.cls = sw->s.cls;
            pw2->pe.ttl_cat = sw->s.ttl_cat;
            pw2->pe.pid = data->pid;
            pw2->pe.tid = data->tid;
            pw2->pe.ppid = 0;
            pw2->pe.ptid = 0;
            pw2->pe.role = sw->s.role; pw2->pe.tc = sw->s.tc; pw2->pe.cnt = sw->s.cnt;
            pw2->pe.jr = sw->s.jr; pw2->pe.mcp = sw->s.mcp;
            pw2->pe.tu = sw->s.tu; pw2->pe.sr = sw->s.sr;
            pw2->pe.fd = -1;
            pw2->pe.ino = 0;
            pw2->pe.igen = 0;
            pw2->pe.wcap = 0;
            pw2->pe.inode_cls = 0;
            pw2->pe.inode_ttl = 0;
            pw2->pe.argv_len = 0;
            bpf_get_current_comm(&pw2->pe.comm, sizeof(pw2->pe.comm));
            /* correlation fields */
            pw2->pe.tool_active_mask = sw->s.tool_active_mask;
            pw2->pe.chain_id = sw->s.chain_id;
            pw2->pe.det_pid = sw->s.det_pid;
            if (new_prompt_chain && prev_chain_id &&
                prev_chain_id != sw->s.chain_id) {
                pw2->pe.related_chain_id = prev_chain_id;
                pw2->pe.related_det_pid = prev_det_pid;
                pw2->pe.relation = R8_REL_PARENT_CHAIN;
            }
            __u64 *c2 = bpf_map_lookup_elem(&event_id_ctr, &k0);
            if (c2) pw2->pe.event_id = __sync_fetch_and_add(c2, 1);
            __builtin_memcpy(pw2->pe.tool_ids, sw->s.tool_ids, sizeof(pw2->pe.tool_ids));
            __builtin_memcpy(pw2->pe.msg_id,   sw->s.msg_id,   MSG_ID_LEN);
            __builtin_memcpy(pw2->pe.req_id,   sw->s.req_id,   REQID_LEN);
            __builtin_memcpy(pw2->pe.traceparent, sw->s.traceparent, TRACE_LEN);
            emit_prop_event(ctx, &pw2->pe);
        }
    } else {
        /* A normal SSE/body continuation may contain no marker at all.  Keep
         * it attached to its SSL stream so user space can reconstruct the
         * complete request/response instead of routing it through the
         * ambiguous (pid,tid) fallback. */
        struct stag *tag = stream_tag;
        if (!tag)
            tag = lookup_tag(data->pid, data->tid);
        copy_tag_to_data(data, tag);
    }

    return cls;
}

/* ---- TLS capture ----
 * Entry probes remember the call's arguments per thread; return probes read
 * the result, run semantic detection and emit one tls_record. The *_ex
 * variants report the transferred size through an out-pointer. */

struct tls_call {
    __u64 start_ns;
    __u64 ssl;
    __u64 buf;
    __u64 size_out;     /* size_t * for SSL_read_ex/SSL_write_ex, else 0 */
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct tls_call);
} tls_calls SEC(".maps");

static __always_inline int tls_call_begin(void *ssl, const void *buf, size_t *size_out)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)id;
    struct tls_call call = {};

    if (!in_capture_scope(id >> 32, (__u32)bpf_get_current_uid_gid()))
        return 0;
    call.start_ns = bpf_ktime_get_ns();
    call.ssl = (__u64)ssl;
    call.buf = (__u64)buf;
    call.size_out = (__u64)size_out;
    bpf_map_update_elem(&tls_calls, &tid, &call, BPF_ANY);
    return 0;
}

static __always_inline int tls_call_end(struct pt_regs *ctx, __u8 dir, bool sized_by_ptr)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)id;
    struct tls_call *pending = bpf_map_lookup_elem(&tls_calls, &tid);
    struct tls_call call;
    struct tls_record *rec;
    long rc = PT_REGS_RC(ctx);
    __s64 size;

    if (!pending)
        return 0;
    call = *pending;
    bpf_map_delete_elem(&tls_calls, &tid);

    if (sized_by_ptr) {
        size_t moved = 0;

        if ((int)rc != 1 || !call.size_out)
            return 0;
        if (bpf_probe_read_user(&moved, sizeof(moved), (void *)call.size_out))
            return 0;
        size = (__s64)moved;
    } else {
        size = (int)rc;
    }
    if (size <= 0 || !call.buf)
        return 0;

    rec = bpf_ringbuf_reserve(&rb, sizeof(*rec), 0);
    if (!rec) {
        count_collector_stat(COLLECTOR_STAT_RINGBUF_DROPPED);
        return 0;
    }

    /* Ring buffer memory is not zeroed: set every header field explicitly. */
    rec->ts_ns = bpf_ktime_get_ns();
    rec->latency_ns = rec->ts_ns - call.start_ns;
    rec->pid = id >> 32;
    rec->tid = tid;
    rec->uid = (__u32)bpf_get_current_uid_gid();
    rec->size = (__u32)size;
    rec->captured = 0;
    rec->dir = dir;
    bpf_get_current_comm(rec->comm, sizeof(rec->comm));
    rec->cls = SEM_U;
    rec->role = rec->tc = rec->cnt = rec->jr = 0;
    rec->mcp = rec->tu = rec->sr = 0;
    rec->tool_active_mask = 0;
    rec->event_id = 0;
    rec->chain_id = 0;
    for (int i = 0; i < TOOL_SLOTS; i++)
        rec->tool_ids[i][0] = 0;
    rec->msg_id[0] = 0;
    rec->req_id[0] = 0;
    rec->traceparent[0] = 0;

    rec->cls = detect_semantics(ctx, call.buf, (int)size, dir, call.ssl, rec);

    if (copy_payload) {
        __u32 n = (__u32)size;

        if (n > TLS_PAYLOAD_MAX)
            n = TLS_PAYLOAD_MAX;
        n &= (2 * TLS_PAYLOAD_MAX - 1);     /* bound for the verifier */
        if (n <= TLS_PAYLOAD_MAX &&
            bpf_probe_read_user(rec->payload, n, (void *)call.buf) == 0)
            rec->captured = n;
    }

    bpf_ringbuf_submit(rec, 0);
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(tls_rw_enter, void *ssl, void *buf, int num)
{
    return tls_call_begin(ssl, buf, NULL);
}

SEC("uprobe")
int BPF_UPROBE(tls_rw_ex_enter, void *ssl, void *buf, size_t num, size_t *moved)
{
    return tls_call_begin(ssl, buf, moved);
}

SEC("uretprobe")
int BPF_URETPROBE(tls_read_exit)
{
    return tls_call_end(ctx, TLS_DIR_READ, false);
}

SEC("uretprobe")
int BPF_URETPROBE(tls_write_exit)
{
    return tls_call_end(ctx, TLS_DIR_WRITE, false);
}

SEC("uretprobe")
int BPF_URETPROBE(tls_read_ex_exit)
{
    return tls_call_end(ctx, TLS_DIR_READ, true);
}

SEC("uretprobe")
int BPF_URETPROBE(tls_write_ex_exit)
{
    return tls_call_end(ctx, TLS_DIR_WRITE, true);
}

/* ---- R3: Fork/Clone inherit ---- */

static __always_inline int r3_inherit_child(struct pt_regs *ctx, int child_pid)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 ppid = pid_tgid >> 32;
    u32 ptid = (u32)pid_tgid;

    if (child_pid <= 0)
        return 0;
    if (is_excluded_pid(ppid) || is_excluded_pid((__u32)child_pid))
        return 0;

    struct stag *tag = lookup_tag(ppid, ptid);
    if (!tag)
        return 0;

    __u32 k0 = 0;
    struct stag_wrapper *sw = bpf_map_lookup_elem(&stag_scratch, &k0);
    if (!sw) return 0;
    __builtin_memset(&sw->s, 0, sizeof(sw->s));
    sw->s = *tag;

    struct thash child_key = { .pid = child_pid, .tid = child_pid };
    bpf_map_update_elem(&thread_tag, &child_key, &sw->s, BPF_ANY);

    struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
    if (!pw) return 0;
    pe_clear(&pw->pe);
    pw->pe.ts = bpf_ktime_get_ns();
    pw->pe.rule = PROP_R3;
    pw->pe.cls = tag->cls;
    pw->pe.ttl_cat = tag->ttl_cat;
    pw->pe.pid = child_pid;
    pw->pe.tid = child_pid;
    pw->pe.ppid = ppid;
    pw->pe.ptid = ptid;
    pw->pe.role = tag->role; pw->pe.tc = tag->tc; pw->pe.cnt = tag->cnt;
    pw->pe.jr = tag->jr; pw->pe.mcp = tag->mcp; pw->pe.tu = tag->tu; pw->pe.sr = tag->sr;
    pw->pe.fd = -1;
    pw->pe.ino = 0;
    pw->pe.igen = 0;
    pw->pe.wcap = 0;
    pw->pe.inode_cls = 0;
    pw->pe.inode_ttl = 0;
    pw->pe.argv_len = 0;
    bpf_get_current_comm(&pw->pe.comm, sizeof(pw->pe.comm));
    pe_copy_ids(&pw->pe, tag);
    pe_stamp_event_id(&pw->pe);
    emit_prop_event(ctx, &pw->pe);
    return 0;
}

SEC("kretprobe/__x64_sys_clone")
int BPF_KRETPROBE(r3_clone)
{
    return r3_inherit_child(ctx, PT_REGS_RC(ctx));
}

SEC("kretprobe/__x64_sys_clone3")
int BPF_KRETPROBE(r3_clone3)
{
    return r3_inherit_child(ctx, PT_REGS_RC(ctx));
}

SEC("kretprobe/__x64_sys_fork")
int BPF_KRETPROBE(r3_fork)
{
    return r3_inherit_child(ctx, PT_REGS_RC(ctx));
}

SEC("kretprobe/__x64_sys_vfork")
int BPF_KRETPROBE(r3_vfork)
{
    return r3_inherit_child(ctx, PT_REGS_RC(ctx));
}

/* ---- R4: Write label ---- */

/* fd→inode resolution via BPF_CORE_READ chain.
 * Also checks if the file is a regular file (S_IFREG).
 * Returns inode number, sets *igen and *is_reg. */
static __always_inline __u64 resolve_fd_inode(__s32 fd, __u32 *igen, __u32 *is_reg)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) return 0;

    struct files_struct *files = BPF_CORE_READ(task, files);
    if (!files) return 0;

    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt) return 0;

    unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
    if ((unsigned int)fd >= max_fds) return 0;

    struct file **fd_array = BPF_CORE_READ(fdt, fd);
    if (!fd_array) return 0;

    struct file *file;
    bpf_core_read(&file, sizeof(file), fd_array + fd);
    if (!file) return 0;

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return 0;

    /* Check if regular file: i_mode & S_IFREG == 0100000 */
    __u16 mode = BPF_CORE_READ(inode, i_mode);
    *is_reg = ((mode & 0xF000) == 0x8000) ? 1 : 0;

    *igen = BPF_CORE_READ(inode, i_generation);
    return BPF_CORE_READ(inode, i_ino);
}

/* Resolve fd → raw inode i_mode. Used by R9 read probe to allowlist
 * pipe (S_IFIFO=0x1000) and regular file (S_IFREG=0x8000) reads, rejecting
 * socket (S_IFSOCK=0xC000), char-device (S_IFCHR=0x2000), block-device
 * (S_IFBLK=0x6000), directory (S_IFDIR=0x4000), symlink (S_IFLNK=0xA000).
 * Returns 0 on any failure (caller treats as "reject"). */
static __always_inline __u16 resolve_fd_mode(__s32 fd)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) return 0;

    struct files_struct *files = BPF_CORE_READ(task, files);
    if (!files) return 0;

    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt) return 0;

    unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
    if ((unsigned int)fd >= max_fds) return 0;

    struct file **fd_array = BPF_CORE_READ(fdt, fd);
    if (!fd_array) return 0;

    struct file *file;
    bpf_core_read(&file, sizeof(file), fd_array + fd);
    if (!file) return 0;

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return 0;

    return BPF_CORE_READ(inode, i_mode);
}

static __always_inline int track_tagged_tcp_socket_write(__u32 pid, __u32 tid, __s32 fd)
{
    if (net_prop_mode < NET_PROP_STATE)
        return 0;
    if (!lookup_tag(pid, tid))
        return 0;

    struct sock_key sk = {};
    if (!get_fd_sock_key(pid, fd, &sk) || sk.proto != 6)
        return 0;

    struct fd_arg fda = { .fd = fd, .buf_ptr = 0, .ino = 0, .igen = 0, .is_reg = 0 };
    bpf_map_update_elem(&fd_args, &tid, &fda, BPF_ANY);
    return 1;
}

static __always_inline void finish_tagged_tcp_socket_write(__u32 pid, __u32 tid,
                                                           struct fd_arg *fda,
                                                           struct stag *tag)
{
    if (!fda || !tag || net_prop_mode < NET_PROP_STATE)
        return;

    struct sock_key sk = {};
    if (get_fd_sock_key(pid, fda->fd, &sk) && sk.proto == 6)
        write_flow_label(&sk, tag);
}

SEC("kprobe/__x64_sys_write")
int BPF_KPROBE_SYSCALL(r4_write_enter, int fd, const void *buf, size_t count) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    struct stag *tag = lookup_tag(pid, tid);
    if (!tag)
        return 0;

    if (track_tagged_tcp_socket_write(pid, tid, fd))
        return 0;

    /* Pre-resolve fd→inode and check if it's a regular file */
    __u32 igen = 0, is_reg = 0;
    __u64 ino = resolve_fd_inode(fd, &igen, &is_reg);
    if (!is_reg)
        return 0;  /* Skip writes to pipes, sockets, devices (terminal noise) */

    struct fd_arg fda = { .fd = fd, .buf_ptr = (__u64)buf, .ino = ino, .igen = igen, .is_reg = 1 };
    bpf_map_update_elem(&fd_args, &tid, &fda, BPF_ANY);
    return 0;
}

SEC("kretprobe/__x64_sys_write")
int BPF_KRETPROBE(r4_write) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    struct fd_arg *fda = bpf_map_lookup_elem(&fd_args, &tid);
    if (!fda)
        return 0;

    struct stag *tag = lookup_tag(pid, tid);
    if (!tag) {
        bpf_map_delete_elem(&fd_args, &tid);
        return 0;
    }

    int written = PT_REGS_RC(ctx);
    if (written <= 0) {
        bpf_map_delete_elem(&fd_args, &tid);
        return 0;
    }

    if (!fda->is_reg) {
        finish_tagged_tcp_socket_write(pid, tid, fda, tag);
        bpf_map_delete_elem(&fd_args, &tid);
        return 0;
    }

    /* Use pre-resolved inode from entry probe */
    __u64 ino = fda->ino;
    __u32 igen = fda->igen;

    /* Write tag to inode_label_map */
    if (ino > 0) {
        __u32 slot = (tag->cls == SEM_T) ? 0 : 1;

        if (tag->cls == SEM_T) {
            struct ikey s0 = { .ino = ino, .slot = 0 };
            struct stag *existing = bpf_map_lookup_elem(&inode_label, &s0);
            if (existing && existing->cls != SEM_T) {
                __u32 k0 = 0;
                struct stag_wrapper *sw2 = bpf_map_lookup_elem(&stag_scratch, &k0);
                if (sw2) {
                    __builtin_memset(&sw2->s, 0, sizeof(sw2->s));
                    sw2->s = *existing;
                    struct ikey s1 = { .ino = ino, .slot = 1 };
                    bpf_map_update_elem(&inode_label, &s1, &sw2->s, BPF_ANY);
                }
            }
        }

        __u32 k0 = 0;
        struct stag_wrapper *sw = bpf_map_lookup_elem(&stag_scratch, &k0);
        if (!sw) {
            bpf_map_delete_elem(&fd_args, &tid);
            return 0;
        }
        __builtin_memset(&sw->s, 0, sizeof(sw->s));
        sw->s = *tag;
        sw->s.ts = bpf_ktime_get_ns();
        struct ikey ik = { .ino = ino, .slot = slot };
        bpf_map_update_elem(&inode_label, &ik, &sw->s, BPF_ANY);
    }

    /* Get pathname from fd_paths map */
    struct fpk pfk = { .pid = pid, .fd = fda->fd };
    struct fd_path_entry *fpe = bpf_map_lookup_elem(&fd_paths, &pfk);

    /* Emit R4 propagation event */
    __u32 k0 = 0;
    struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
    if (!pw) {
        bpf_map_delete_elem(&fd_args, &tid);
        return 0;
    }
    pe_clear(&pw->pe);
    pw->pe.ts = bpf_ktime_get_ns();
    pw->pe.rule = PROP_R4;
    pw->pe.cls = tag->cls;
    pw->pe.ttl_cat = tag->ttl_cat;
    pw->pe.pid = pid;
    pw->pe.tid = tid;
    pw->pe.ppid = 0;
    pw->pe.ptid = 0;
    pw->pe.role = tag->role; pw->pe.tc = tag->tc; pw->pe.cnt = tag->cnt;
    pw->pe.jr = tag->jr; pw->pe.mcp = tag->mcp; pw->pe.tu = tag->tu; pw->pe.sr = tag->sr;
    pw->pe.fd = fda->fd;
    pw->pe.ino = ino;
    pw->pe.igen = igen;
    pw->pe.wcap = 0;
    pw->pe.inode_cls = 0;
    pw->pe.inode_ttl = 0;
    pw->pe.argv_len = 0;
    bpf_get_current_comm(&pw->pe.comm, sizeof(pw->pe.comm));

    if (fpe)
        bpf_probe_read_kernel_str(pw->pe.fpath, FPATH_LEN, fpe->path);
    else
        pw->pe.fpath[0] = '\0';

    /* Capture write buffer content */
    if (fda->buf_ptr && written > 0) {
        __u32 to_copy = (u32)written;
        if (to_copy > WBUF_LEN) to_copy = WBUF_LEN;
        to_copy &= 0x1ff;
        long r = bpf_probe_read_user(pw->pe.wbuf, to_copy, (char *)fda->buf_ptr);
        pw->pe.wcap = (r == 0) ? to_copy : 0;
    }

    pe_copy_ids(&pw->pe, tag);
    pe_stamp_event_id(&pw->pe);

    emit_prop_event(ctx, &pw->pe);

    bpf_map_delete_elem(&fd_args, &tid);
    return 0;
}

SEC("kprobe/__x64_sys_writev")
int BPF_KPROBE_SYSCALL(r12_writev_enter, unsigned long fd, const struct iovec *vec,
                       unsigned long vlen)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return track_tagged_tcp_socket_write(pid_tgid >> 32, (__u32)pid_tgid, (__s32)fd);
}

SEC("kretprobe/__x64_sys_writev")
int BPF_KRETPROBE(r12_writev_exit)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;
    long written = PT_REGS_RC(ctx);

    struct fd_arg *fda = bpf_map_lookup_elem(&fd_args, &tid);
    if (!fda || fda->is_reg)
        return 0;

    if (written > 0) {
        struct stag *tag = lookup_tag(pid, tid);
        finish_tagged_tcp_socket_write(pid, tid, fda, tag);
    }

    bpf_map_delete_elem(&fd_args, &tid);
    return 0;
}

SEC("kprobe/__x64_sys_pwrite64")
int BPF_KPROBE_SYSCALL(r4_pwrite_enter, int fd, const void *buf, size_t count, loff_t pos) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    struct stag *tag = lookup_tag(pid, tid);
    if (!tag)
        return 0;

    __u32 igen = 0, is_reg = 0;
    __u64 ino = resolve_fd_inode(fd, &igen, &is_reg);
    if (!is_reg)
        return 0;

    struct fd_arg fda = { .fd = fd, .buf_ptr = (__u64)buf, .ino = ino, .igen = igen, .is_reg = 1 };
    bpf_map_update_elem(&fd_args, &tid, &fda, BPF_ANY);
    return 0;
}

SEC("kretprobe/__x64_sys_pwrite64")
int BPF_KRETPROBE(r4_pwrite) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    struct fd_arg *fda = bpf_map_lookup_elem(&fd_args, &tid);
    if (!fda || !fda->is_reg)
        return 0;

    struct stag *tag = lookup_tag(pid, tid);
    if (!tag) {
        bpf_map_delete_elem(&fd_args, &tid);
        return 0;
    }

    int written = PT_REGS_RC(ctx);
    if (written <= 0) {
        bpf_map_delete_elem(&fd_args, &tid);
        return 0;
    }

    __u64 ino = fda->ino;
    __u32 igen = fda->igen;

    if (ino > 0) {
        __u32 slot = (tag->cls == SEM_T) ? 0 : 1;
        __u32 k0 = 0;
        struct stag_wrapper *sw = bpf_map_lookup_elem(&stag_scratch, &k0);
        if (!sw) {
            bpf_map_delete_elem(&fd_args, &tid);
            return 0;
        }
        __builtin_memset(&sw->s, 0, sizeof(sw->s));
        sw->s = *tag;
        sw->s.ts = bpf_ktime_get_ns();
        struct ikey ik = { .ino = ino, .slot = slot };
        bpf_map_update_elem(&inode_label, &ik, &sw->s, BPF_ANY);
    }

    struct fpk pfk = { .pid = pid, .fd = fda->fd };
    struct fd_path_entry *fpe = bpf_map_lookup_elem(&fd_paths, &pfk);

    __u32 k0 = 0;
    struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
    if (!pw) {
        bpf_map_delete_elem(&fd_args, &tid);
        return 0;
    }
    pe_clear(&pw->pe);
    pw->pe.ts = bpf_ktime_get_ns();
    pw->pe.rule = PROP_R4;
    pw->pe.cls = tag->cls;
    pw->pe.ttl_cat = tag->ttl_cat;
    pw->pe.pid = pid;
    pw->pe.tid = tid;
    pw->pe.role = tag->role; pw->pe.tc = tag->tc; pw->pe.cnt = tag->cnt;
    pw->pe.jr = tag->jr; pw->pe.mcp = tag->mcp; pw->pe.tu = tag->tu; pw->pe.sr = tag->sr;
    pw->pe.fd = fda->fd;
    pw->pe.ino = ino;
    pw->pe.igen = igen;
    pw->pe.wcap = 0;
    pw->pe.inode_cls = 0;
    pw->pe.inode_ttl = 0;
    pw->pe.argv_len = 0;
    bpf_get_current_comm(&pw->pe.comm, sizeof(pw->pe.comm));

    if (fpe)
        bpf_probe_read_kernel_str(pw->pe.fpath, FPATH_LEN, fpe->path);

    pe_copy_ids(&pw->pe, tag);
    pe_stamp_event_id(&pw->pe);
    emit_prop_event(ctx, &pw->pe);

    bpf_map_delete_elem(&fd_args, &tid);
    return 0;
}

/* ---- R5: Connect label ---- */

SEC("kprobe/__x64_sys_connect")
int BPF_KPROBE_SYSCALL(r5_connect_enter, int fd, const struct sockaddr *addr, int addrlen) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tid = (u32)pid_tgid;

    struct connect_arg ca = { .fd = fd };
    ca.has_user_sk = read_connect_user_sockaddr(addr, &ca.user_sk);
    bpf_map_update_elem(&connect_args, &tid, &ca, BPF_ANY);
    return 0;
}

SEC("kretprobe/__x64_sys_connect")
int BPF_KRETPROBE(r5_connect) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    struct stag *tag = lookup_tag(pid, tid);
    if (!tag) {
        bpf_map_delete_elem(&connect_args, &tid);
        return 0;
    }

    int ret = PT_REGS_RC(ctx);
    if (ret < 0 && ret != -115) { /* -EINPROGRESS: nonblocking connect in progress */
        bpf_map_delete_elem(&connect_args, &tid);
        return 0;
    }

    struct connect_arg *cap = bpf_map_lookup_elem(&connect_args, &tid);
    __s32 fd = cap ? cap->fd : -1;
    struct sock_key nsk = {};
    int have_sock = 0;
    if (fd >= 0)
        have_sock = get_fd_sock_key(pid, fd, &nsk);
    if (cap && cap->has_user_sk) {
        if (!have_sock) {
            nsk = cap->user_sk;
            have_sock = 1;
        } else {
            if (!nsk.daddr4 && !nsk.daddr6[0]) {
                nsk.daddr4 = cap->user_sk.daddr4;
                __builtin_memcpy(nsk.daddr6, cap->user_sk.daddr6, sizeof(nsk.daddr6));
            }
            if (!nsk.dport)
                nsk.dport = cap->user_sk.dport;
            if (!nsk.family)
                nsk.family = cap->user_sk.family;
            if (!nsk.proto)
                nsk.proto = cap->user_sk.proto;
        }
    }

    /* Compatibility fd label plus the new stable socket label. */
    if (fd >= 0) {
        __u32 k0 = 0;
        struct stag_wrapper *sw = bpf_map_lookup_elem(&stag_scratch, &k0);
        if (sw) {
            __builtin_memset(&sw->s, 0, sizeof(sw->s));
            sw->s = *tag;
            sw->s.ts = bpf_ktime_get_ns();
            struct skey sk = { .pid = pid, .fd = fd };
            bpf_map_update_elem(&socket_label, &sk, &sw->s, BPF_ANY);
        }
    }
    if (have_sock)
        write_sock_label(&nsk, tag);

    __u32 k0 = 0;
    struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
    if (!pw) {
        bpf_map_delete_elem(&connect_args, &tid);
        return 0;
    }
    pe_clear(&pw->pe);
    fill_prop_from_tag(&pw->pe, tag, pid, tid, PROP_R5);
    pw->pe.ino = 0;
    pw->pe.igen = 0;
    pw->pe.wcap = 0;
    pw->pe.inode_cls = 0;
    pw->pe.inode_ttl = 0;
    pw->pe.argv_len = 0;
    if (have_sock)
        pe_copy_net(&pw->pe, &nsk, 1, fd, fd, -1, ret, 0);
    else
        pw->pe.fd = fd;
    pe_stamp_event_id(&pw->pe);
    emit_prop_event(ctx, &pw->pe);

    bpf_map_delete_elem(&connect_args, &tid);
    return 0;
}

/* ---- R11-R14: Network data propagation ---- */

static __always_inline int net_send_enter_common(__u32 pid, __u32 tid, __s32 fd,
                                                 const void *buf, size_t len)
{
    struct sock_key sk = {};
    if (!get_fd_sock_key(pid, fd, &sk))
        return 0;
    struct stag *ttag = lookup_tag(pid, tid);
    struct stag *stag = bpf_map_lookup_elem(&sock_label, &sk);
    if (!ttag) {
        if (!stag)
            return 0;
        if (net_prop_mode == NET_PROP_STATE)
            return 0;
    }
    if (ttag && net_prop_mode == NET_PROP_STATE && !net_tag_can_replace(ttag, stag))
        return 0;
    struct net_arg na = { .fd = fd, .buf_ptr = (__u64)buf, .len = len, .sk = sk, .is_sock = 1 };
    bpf_map_update_elem(&net_args, &tid, &na, BPF_ANY);
    return 0;
}

static __always_inline int net_send_exit_common(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;
    long ret = PT_REGS_RC(ctx);

    struct net_arg *na = bpf_map_lookup_elem(&net_args, &tid);
    if (!na || !na->is_sock)
        return 0;
    if (ret > 0) {
        struct stag *ttag = lookup_tag(pid, tid);
        struct stag *stag = bpf_map_lookup_elem(&sock_label, &na->sk);
        int changed = net_tag_can_replace(ttag, stag);
        struct stag *src = ttag;
        if (!src)
            src = stag;
        if (changed)
            write_sock_label(&na->sk, ttag);
        else if (ttag)
            write_flow_label(&na->sk, ttag);
        if (src && (net_prop_mode == NET_PROP_FULL ||
                    (net_prop_mode == NET_PROP_STATE && changed))) {
            __u32 k0 = 0;
            struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
            if (pw) {
                pe_clear(&pw->pe);
                fill_prop_from_tag(&pw->pe, src, pid, tid, PROP_R12);
                pe_copy_net(&pw->pe, &na->sk, 3, na->fd, na->fd, -1, (__s32)ret, (__u32)ret);
                pe_stamp_event_id(&pw->pe);
                emit_prop_event(ctx, &pw->pe);
            }
        }
    }
    bpf_map_delete_elem(&net_args, &tid);
    return 0;
}

static __always_inline int net_recv_enter_common(__u32 pid, __u32 tid, __s32 fd,
                                                 void *buf, size_t len)
{
    struct sock_key sk = {};
    if (!get_fd_sock_key(pid, fd, &sk))
        return 0;
    struct stag *ttag = lookup_tag(pid, tid);
    struct stag *stag = bpf_map_lookup_elem(&sock_label, &sk);
    struct stag *flow_tag = lookup_flow_label(&sk);
    if (flow_tag && net_tag_can_replace(flow_tag, stag)) {
        write_sock_label(&sk, flow_tag);
        stag = bpf_map_lookup_elem(&sock_label, &sk);
    }
    if (!stag) {
        if (!ttag)
            return 0;
        if (net_prop_mode == NET_PROP_STATE)
            return 0;
    }
    if (stag && net_prop_mode == NET_PROP_STATE && !net_tag_can_replace(stag, ttag))
        return 0;
    struct net_arg na = { .fd = fd, .buf_ptr = (__u64)buf, .len = len, .sk = sk, .is_sock = 1 };
    bpf_map_update_elem(&net_args, &tid, &na, BPF_ANY);
    return 0;
}

static __always_inline int net_recv_exit_common(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;
    long ret = PT_REGS_RC(ctx);

    struct net_arg *na = bpf_map_lookup_elem(&net_args, &tid);
    if (!na || !na->is_sock)
        return 0;
    if (ret > 0) {
        struct stag *ttag = lookup_tag(pid, tid);
        struct stag *stag = bpf_map_lookup_elem(&sock_label, &na->sk);
        int changed = 0;
        if (stag)
            changed = attach_sock_tag_to_thread(pid, tid, stag);
        struct stag *src = stag;
        if (!src)
            src = ttag;
        if (src && (net_prop_mode == NET_PROP_FULL ||
                    (net_prop_mode == NET_PROP_STATE && changed))) {
            __u32 k0 = 0;
            struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
            if (pw) {
                pe_clear(&pw->pe);
                fill_prop_from_tag(&pw->pe, src, pid, tid, PROP_R13);
                pe_copy_net(&pw->pe, &na->sk, 4, na->fd, na->fd, -1, (__s32)ret, (__u32)ret);
                pe_stamp_event_id(&pw->pe);
                emit_prop_event(ctx, &pw->pe);
            }
        }
    }
    bpf_map_delete_elem(&net_args, &tid);
    return 0;
}

SEC("kprobe/__x64_sys_sendto")
int BPF_KPROBE_SYSCALL(r12_sendto_enter, int fd, const void *buf, size_t len,
                       unsigned int flags, const struct sockaddr *addr, int addr_len)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return net_send_enter_common(pid_tgid >> 32, (__u32)pid_tgid, fd, buf, len);
}

SEC("kretprobe/__x64_sys_sendto")
int BPF_KRETPROBE(r12_sendto_exit)
{
    return net_send_exit_common(ctx);
}

SEC("kprobe/__x64_sys_sendmsg")
int BPF_KPROBE_SYSCALL(r12_sendmsg_enter, int fd, const struct user_msghdr *msg, unsigned int flags)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return net_send_enter_common(pid_tgid >> 32, (__u32)pid_tgid, fd, 0, 0);
}

SEC("kretprobe/__x64_sys_sendmsg")
int BPF_KRETPROBE(r12_sendmsg_exit)
{
    return net_send_exit_common(ctx);
}

SEC("kprobe/__x64_sys_recvfrom")
int BPF_KPROBE_SYSCALL(r13_recvfrom_enter, int fd, void *buf, size_t len,
                       unsigned int flags, struct sockaddr *addr, int *addr_len)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return net_recv_enter_common(pid_tgid >> 32, (__u32)pid_tgid, fd, buf, len);
}

SEC("kretprobe/__x64_sys_recvfrom")
int BPF_KRETPROBE(r13_recvfrom_exit)
{
    return net_recv_exit_common(ctx);
}

SEC("kprobe/__x64_sys_recvmsg")
int BPF_KPROBE_SYSCALL(r13_recvmsg_enter, int fd, struct user_msghdr *msg, unsigned int flags)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return net_recv_enter_common(pid_tgid >> 32, (__u32)pid_tgid, fd, 0, 0);
}

SEC("kretprobe/__x64_sys_recvmsg")
int BPF_KRETPROBE(r13_recvmsg_exit)
{
    return net_recv_exit_common(ctx);
}

static __always_inline int accept_enter_common(__u32 pid, __u32 tid, __s32 fd)
{
    struct sock_key sk = {};
    if (!get_fd_sock_key(pid, fd, &sk))
        return 0;
    /* Always keep enough state to inspect the accepted fd on exit.  The
     * listener often has no tag; the accepted socket may still match a flow
     * label written by the tagged client side. */
    struct net_arg na = { .fd = fd, .sk = sk, .is_sock = 1 };
    bpf_map_update_elem(&net_args, &tid, &na, BPF_ANY);
    return 0;
}

static __always_inline int accept_exit_common(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;
    int newfd = PT_REGS_RC(ctx);
    struct net_arg *na = bpf_map_lookup_elem(&net_args, &tid);
    if (!na || !na->is_sock)
        return 0;
    if (newfd >= 0) {
        struct sock_key newsk = {};
        if (get_fd_sock_key(pid, newfd, &newsk)) {
            struct stag *ttag = lookup_tag(pid, tid);
            struct stag *lst = bpf_map_lookup_elem(&sock_label, &na->sk);
            struct stag *flow = lookup_flow_label(&newsk);
            struct stag *src = flow;
            if (!src)
                src = lst;
            if (!src)
                src = ttag;
            if (src) {
                write_sock_label(&newsk, src);
                struct stag *emit_src = bpf_map_lookup_elem(&sock_label, &newsk);
                if (emit_src) {
                    __u32 k0 = 0;
                    struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
                    if (pw) {
                        pe_clear(&pw->pe);
                        fill_prop_from_tag(&pw->pe, emit_src, pid, tid, PROP_R11);
                        pe_copy_net(&pw->pe, &newsk, 2, newfd, na->fd, newfd, newfd, 0);
                        pe_stamp_event_id(&pw->pe);
                        emit_prop_event(ctx, &pw->pe);
                    }
                }
            }
        }
    }
    bpf_map_delete_elem(&net_args, &tid);
    return 0;
}

SEC("kprobe/__x64_sys_accept")
int BPF_KPROBE_SYSCALL(r11_accept_enter, int fd, struct sockaddr *upeer_sockaddr,
                       int *upeer_addrlen)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return accept_enter_common(pid_tgid >> 32, (__u32)pid_tgid, fd);
}

SEC("kretprobe/__x64_sys_accept")
int BPF_KRETPROBE(r11_accept_exit)
{
    return accept_exit_common(ctx);
}

SEC("kprobe/__x64_sys_accept4")
int BPF_KPROBE_SYSCALL(r11_accept4_enter, int fd, struct sockaddr *upeer_sockaddr,
                       int *upeer_addrlen, int flags)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return accept_enter_common(pid_tgid >> 32, (__u32)pid_tgid, fd);
}

SEC("kretprobe/__x64_sys_accept4")
int BPF_KRETPROBE(r11_accept4_exit)
{
    return accept_exit_common(ctx);
}

static __always_inline int dup_enter_common(__u32 pid, __u32 tid, __s32 oldfd, __s32 newfd)
{
    struct sock_key sk = {};
    if (!get_fd_sock_key(pid, oldfd, &sk))
        return 0;
    struct dup_arg da = { .oldfd = oldfd, .newfd = newfd };
    bpf_map_update_elem(&dup_args, &tid, &da, BPF_ANY);
    return 0;
}

static __always_inline int dup_exit_common(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;
    int ret = PT_REGS_RC(ctx);
    struct dup_arg *da = bpf_map_lookup_elem(&dup_args, &tid);
    if (!da)
        return 0;
    if (ret >= 0) {
        __s32 newfd = da->newfd >= 0 ? da->newfd : ret;
        struct sock_key sk = {};
        if (get_fd_sock_key(pid, da->oldfd, &sk)) {
            update_fd_sock_alias(pid, newfd, &sk);
            struct skey old_fk = { .pid = pid, .fd = da->oldfd };
            struct skey new_fk = { .pid = pid, .fd = newfd };
            struct stag *fd_tag = bpf_map_lookup_elem(&socket_label, &old_fk);
            if (fd_tag) {
                __u32 k0 = 0;
                struct stag_wrapper *sw = bpf_map_lookup_elem(&stag_scratch, &k0);
                if (sw) {
                    __builtin_memset(&sw->s, 0, sizeof(sw->s));
                    sw->s = *fd_tag;
                    sw->s.ts = bpf_ktime_get_ns();
                    bpf_map_update_elem(&socket_label, &new_fk, &sw->s, BPF_ANY);
                }
            }
            struct stag *stag = bpf_map_lookup_elem(&sock_label, &sk);
            struct stag *ttag = lookup_tag(pid, tid);
            struct stag *src = stag;
            if (!src)
                src = ttag;
            if (src && net_prop_mode == NET_PROP_FULL) {
                __u32 k0 = 0;
                struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
                if (pw) {
                    pe_clear(&pw->pe);
                    fill_prop_from_tag(&pw->pe, src, pid, tid, PROP_R14);
                    pe_copy_net(&pw->pe, &sk, 5, newfd, da->oldfd, newfd, ret, 0);
                    pe_stamp_event_id(&pw->pe);
                    emit_prop_event(ctx, &pw->pe);
                }
            }
        }
    }
    bpf_map_delete_elem(&dup_args, &tid);
    return 0;
}

SEC("kprobe/__x64_sys_dup")
int BPF_KPROBE_SYSCALL(r14_dup_enter, unsigned int oldfd)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return dup_enter_common(pid_tgid >> 32, (__u32)pid_tgid, oldfd, -1);
}

SEC("kretprobe/__x64_sys_dup")
int BPF_KRETPROBE(r14_dup_exit)
{
    return dup_exit_common(ctx);
}

SEC("kprobe/__x64_sys_dup2")
int BPF_KPROBE_SYSCALL(r14_dup2_enter, unsigned int oldfd, unsigned int newfd)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return dup_enter_common(pid_tgid >> 32, (__u32)pid_tgid, oldfd, newfd);
}

SEC("kretprobe/__x64_sys_dup2")
int BPF_KRETPROBE(r14_dup2_exit)
{
    return dup_exit_common(ctx);
}

SEC("kprobe/__x64_sys_dup3")
int BPF_KPROBE_SYSCALL(r14_dup3_enter, unsigned int oldfd, unsigned int newfd, int flags)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return dup_enter_common(pid_tgid >> 32, (__u32)pid_tgid, oldfd, newfd);
}

SEC("kretprobe/__x64_sys_dup3")
int BPF_KRETPROBE(r14_dup3_exit)
{
    return dup_exit_common(ctx);
}

#define F_DUPFD_CONST 0
#define F_DUPFD_CLOEXEC_CONST 1030

SEC("kprobe/__x64_sys_fcntl")
int BPF_KPROBE_SYSCALL(r14_fcntl_enter, unsigned int fd, unsigned int cmd, unsigned long arg)
{
    if (cmd != F_DUPFD_CONST && cmd != F_DUPFD_CLOEXEC_CONST)
        return 0;
    u64 pid_tgid = bpf_get_current_pid_tgid();
    return dup_enter_common(pid_tgid >> 32, (__u32)pid_tgid, fd, -1);
}

SEC("kretprobe/__x64_sys_fcntl")
int BPF_KRETPROBE(r14_fcntl_exit)
{
    return dup_exit_common(ctx);
}

/* ---- R6: Exec inherit (dual-source) ---- */

SEC("kprobe/__x64_sys_execve")
int BPF_KPROBE_SYSCALL(r6_execve_enter, const char *pathname, const char *argv, const char *envp) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tid = (u32)pid_tgid;

    struct openat_arg ea = { .pathname_ptr = (__u64)pathname };
    bpf_map_update_elem(&execve_args, &tid, &ea, BPF_ANY);
    return 0;
}

SEC("kretprobe/__x64_sys_execve")
int BPF_KRETPROBE(r6_exec) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    int ret = PT_REGS_RC(ctx);
    if (ret < 0) {
        bpf_map_delete_elem(&execve_args, &tid);
        return 0;  /* execve failed */
    }

    /* Source-a: thread tag (who decided to exec) */
    struct stag *tag = lookup_tag(pid, tid);
    __u8 src_a_cls = tag ? tag->cls : SEM_U;
    __u8 src_a_ttl = tag ? tag->ttl_cat : 0;

    /* Source-b: inode label of the executed file (where it came from) */
    /* Resolve executable's inode from the pathname captured at entry */
    struct openat_arg *ea = bpf_map_lookup_elem(&execve_args, &tid);
    __u64 exec_ino = 0;
    __u32 igen = 0;

    if (ea && ea->pathname_ptr) {
        /* Read pathname, then use kern_path to resolve inode.
         * Unfortunately, BPF can't call kern_path. Alternative:
         * after successful execve, the process's executable is replaced.
         * We can resolve the inode from the current task's mm->exe_file. */
        struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
        if (task) {
            struct mm_struct *mm = BPF_CORE_READ(task, mm);
            if (mm) {
                struct file *exe_file = BPF_CORE_READ(mm, exe_file);
                if (exe_file) {
                    struct inode *inode = BPF_CORE_READ(exe_file, f_inode);
                    if (inode) {
                        exec_ino = BPF_CORE_READ(inode, i_ino);
                        igen = BPF_CORE_READ(inode, i_generation);
                    }
                }
            }
        }
    }

    __u8 src_b_cls = SEM_U;
    __u8 src_b_ttl = 0;
    if (exec_ino > 0) {
        struct ikey ik0 = { .ino = exec_ino, .slot = 0 };
        struct stag *inode_tag = bpf_map_lookup_elem(&inode_label, &ik0);
        if (inode_tag) {
            src_b_cls = inode_tag->cls;
            src_b_ttl = inode_tag->ttl_cat;
        }
    }

    /* Tag persists across execve: PID/TID unchanged, so existing thread_tag entries still valid */

    /* Report an exec only when it is part of a causal chain (either source
     * carries a label) or happens inside the capture scope. Other programs on
     * the host, and their command lines, are none of this capture's business. */
    if (!tag && src_b_cls == SEM_U &&
        !in_capture_scope(pid, (__u32)bpf_get_current_uid_gid())) {
        bpf_map_delete_elem(&execve_args, &tid);
        return 0;
    }

    __u32 k0 = 0;
    struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
    if (!pw) {
        bpf_map_delete_elem(&execve_args, &tid);
        return 0;
    }
    pe_clear(&pw->pe);
    pw->pe.ts = bpf_ktime_get_ns();
    pw->pe.rule = PROP_R6;
    pw->pe.cls = src_a_cls;
    pw->pe.ttl_cat = src_a_ttl;
    pw->pe.pid = pid;
    pw->pe.tid = tid;
    pe_fill_current_parent(&pw->pe);
    if (tag) {
        pw->pe.role = tag->role; pw->pe.tc = tag->tc; pw->pe.cnt = tag->cnt;
        pw->pe.jr = tag->jr; pw->pe.mcp = tag->mcp; pw->pe.tu = tag->tu; pw->pe.sr = tag->sr;
    }
    pw->pe.fd = -1;
    pw->pe.ino = exec_ino;
    pw->pe.igen = igen;
    pw->pe.wcap = 0;
    pw->pe.inode_cls = src_b_cls;
    pw->pe.inode_ttl = src_b_ttl;

    /* Read comm (new program name after execve) */
    bpf_get_current_comm(&pw->pe.comm, sizeof(pw->pe.comm));

    /* Read executable path from entry probe's pathname_ptr */
    if (ea && ea->pathname_ptr) {
        bpf_probe_read_user_str(pw->pe.fpath, FPATH_LEN, (char *)ea->pathname_ptr);
    }

    /* Read full cmdline from mm->arg_start (kernel sets this after successful execve) */
    pw->pe.argv_len = 0;
    {
        struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
        if (task) {
            struct mm_struct *mm = BPF_CORE_READ(task, mm);
            if (mm) {
                unsigned long arg_start = BPF_CORE_READ(mm, arg_start);
                unsigned long arg_end = BPF_CORE_READ(mm, arg_end);
                if (arg_start && arg_end > arg_start) {
                    __u32 arg_len = (__u32)(arg_end - arg_start);
                    if (arg_len > ARGV_LEN) arg_len = ARGV_LEN;
                    arg_len &= 0xff;  /* BPF verifier bound */
                    long r = bpf_probe_read_user(pw->pe.argv_buf, arg_len, (char *)arg_start);
                    if (r == 0)
                        pw->pe.argv_len = arg_len;
                }
            }
        }
    }

    pe_copy_ids(&pw->pe, tag);
    pe_stamp_event_id(&pw->pe);
    emit_prop_event(ctx, &pw->pe);

    bpf_map_delete_elem(&execve_args, &tid);
    return 0;
}

/* ---- Openat tracking (fd→pathname for R4) ---- */

/* ---- R9 Read-label probes ----
 * Capture read/pread when the thread (or fd via socket_label) is tagged.
 * This is how tool-result output (bash stdout via pipe → openclaw read) gets
 * tied to the originating tool_call_id. */

SEC("kprobe/__x64_sys_read")
int BPF_KPROBE_SYSCALL(r9_read_enter, int fd, char *buf, size_t count) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    /* R13 disabled: do not label socket reads through the shared read probe. */

    if (!ENABLE_R9_PIPE_READ)
        return 0;

    /* Gate 1: thread must carry a tag. Drop the socket_label fallback —
     * sockets are captured better via SSL_read uprobe (plaintext), so reading
     * the ciphertext side here is pure noise. Also stops socket_label
     * fd-recycling pollution (a closed TLS fd# reopened as a file). */
    if (!lookup_tag(pid, tid))
        return 0;

    /* Gate 2: fd must be a pipe (S_IFIFO=0x1000) only. Regfile (S_IFREG)
     * is dropped because almost all R9 regfile reads turn out to be noise:
     * subprocess dynamic loader (libc.so.6, /proc/self/maps), openclaw
     * session journaling (sessions.json, *.jsonl), V8 JIT cache, and
     * unrelated daemons polling /proc. The only legitimate regfile read
     * we'd lose is a tool reading a workspace file via the Read tool,
     * but that's also captured by the parent agent's SSL_read tool_use
     * arguments — not worth the noise.
     * Pipes preserve the original R9 intent: bash subprocess stdout
     * flowing back through pipe to libuv-worker. */
    __u16 mode = resolve_fd_mode(fd);
    if ((mode & 0xF000) != 0x1000)
        return 0;

    struct fd_arg fa = { .fd = fd, .buf_ptr = (__u64)buf };
    bpf_map_update_elem(&rd_args, &tid, &fa, BPF_ANY);
    return 0;
}

SEC("kretprobe/__x64_sys_read")
int BPF_KRETPROBE(r9_read_exit) {
    /* R13 disabled: shared read exit no longer emits network-recv labels. */

    if (!ENABLE_R9_PIPE_READ)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    long ret = PT_REGS_RC(ctx);
    if (ret <= 0) {
        bpf_map_delete_elem(&rd_args, &tid);
        return 0;
    }

    struct fd_arg *fda = bpf_map_lookup_elem(&rd_args, &tid);
    if (!fda) return 0;

    struct stag *tag = lookup_tag(pid, tid);
    struct skey sk = { .pid = pid, .fd = fda->fd };
    struct stag *sock_tag = bpf_map_lookup_elem(&socket_label, &sk);
    struct stag *src = tag ? tag : sock_tag;
    if (!src) {
        bpf_map_delete_elem(&rd_args, &tid);
        return 0;
    }

    __u32 k0 = 0;
    struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
    if (!pw) { bpf_map_delete_elem(&rd_args, &tid); return 0; }
    pe_clear(&pw->pe);
    pw->pe.ts = bpf_ktime_get_ns();
    pw->pe.rule = PROP_R9;
    pw->pe.cls = src->cls;
    pw->pe.ttl_cat = src->ttl_cat;
    pw->pe.pid = pid;
    pw->pe.tid = tid;
    pw->pe.role = src->role; pw->pe.tc = src->tc; pw->pe.cnt = src->cnt;
    pw->pe.jr = src->jr; pw->pe.mcp = src->mcp; pw->pe.tu = src->tu; pw->pe.sr = src->sr;
    pw->pe.fd = fda->fd;

    /* Captured read bytes into wbuf (reuses the field; user-space prints it). */
    __u32 cap = (__u32)ret;
    if (cap > WBUF_LEN) cap = WBUF_LEN;
    cap &= 0x1ff;
    long r = bpf_probe_read_user(pw->pe.wbuf, cap, (char *)fda->buf_ptr);
    pw->pe.wcap = (r == 0) ? cap : 0;

    /* fpath from fd_paths if openat tracked this fd. */
    struct fpk pfk = { .pid = pid, .fd = fda->fd };
    struct fd_path_entry *fpe = bpf_map_lookup_elem(&fd_paths, &pfk);
    if (fpe) bpf_probe_read_kernel_str(pw->pe.fpath, FPATH_LEN, fpe->path);

    bpf_get_current_comm(&pw->pe.comm, sizeof(pw->pe.comm));
    pe_copy_ids(&pw->pe, src);
    pe_stamp_event_id(&pw->pe);
    emit_prop_event(ctx, &pw->pe);

    bpf_map_delete_elem(&rd_args, &tid);
    return 0;
}

SEC("kprobe/__x64_sys_pread64")
int BPF_KPROBE_SYSCALL(r9_pread_enter, int fd, char *buf, size_t count, loff_t pos) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    /* Same gate logic as r9_read_enter: thread tagged AND fd is a pipe. */
    if (!lookup_tag(pid, tid))
        return 0;
    __u16 mode = resolve_fd_mode(fd);
    if ((mode & 0xF000) != 0x1000)
        return 0;

    struct fd_arg fa = { .fd = fd, .buf_ptr = (__u64)buf };
    bpf_map_update_elem(&rd_args, &tid, &fa, BPF_ANY);
    return 0;
}

SEC("kretprobe/__x64_sys_pread64")
int BPF_KRETPROBE(r9_pread_exit) {
    /* Same handler shape as r9_read_exit; we forward through it by inlining. */
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    long ret = PT_REGS_RC(ctx);
    if (ret <= 0) {
        bpf_map_delete_elem(&rd_args, &tid);
        return 0;
    }

    struct fd_arg *fda = bpf_map_lookup_elem(&rd_args, &tid);
    if (!fda) return 0;

    struct stag *tag = lookup_tag(pid, tid);
    struct skey sk = { .pid = pid, .fd = fda->fd };
    struct stag *sock_tag = bpf_map_lookup_elem(&socket_label, &sk);
    struct stag *src = tag ? tag : sock_tag;
    if (!src) {
        bpf_map_delete_elem(&rd_args, &tid);
        return 0;
    }

    __u32 k0 = 0;
    struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
    if (!pw) { bpf_map_delete_elem(&rd_args, &tid); return 0; }
    pe_clear(&pw->pe);
    pw->pe.ts = bpf_ktime_get_ns();
    pw->pe.rule = PROP_R9;
    pw->pe.cls = src->cls;
    pw->pe.ttl_cat = src->ttl_cat;
    pw->pe.pid = pid;
    pw->pe.tid = tid;
    pw->pe.role = src->role; pw->pe.tc = src->tc; pw->pe.cnt = src->cnt;
    pw->pe.jr = src->jr; pw->pe.mcp = src->mcp; pw->pe.tu = src->tu; pw->pe.sr = src->sr;
    pw->pe.fd = fda->fd;

    __u32 cap = (__u32)ret;
    if (cap > WBUF_LEN) cap = WBUF_LEN;
    cap &= 0x1ff;
    long r = bpf_probe_read_user(pw->pe.wbuf, cap, (char *)fda->buf_ptr);
    pw->pe.wcap = (r == 0) ? cap : 0;

    struct fpk pfk = { .pid = pid, .fd = fda->fd };
    struct fd_path_entry *fpe = bpf_map_lookup_elem(&fd_paths, &pfk);
    if (fpe) bpf_probe_read_kernel_str(pw->pe.fpath, FPATH_LEN, fpe->path);

    bpf_get_current_comm(&pw->pe.comm, sizeof(pw->pe.comm));
    pe_copy_ids(&pw->pe, src);
    pe_stamp_event_id(&pw->pe);
    emit_prop_event(ctx, &pw->pe);

    bpf_map_delete_elem(&rd_args, &tid);
    return 0;
}

/* ---- R10 Close (fd lifecycle eviction) ----
 * Reaps socket_label and fd_paths entries to keep maps from filling up over
 * long-running runs. No prop_evt emitted (volume too high, no info value). */
SEC("kprobe/__x64_sys_close")
int BPF_KPROBE_SYSCALL(r10_close, int fd) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct skey sk = { .pid = pid, .fd = fd };
    bpf_map_delete_elem(&socket_label, &sk);
    bpf_map_delete_elem(&fd_sock_alias, &sk);
    struct fpk pfk = { .pid = pid, .fd = fd };
    bpf_map_delete_elem(&fd_paths, &pfk);
    return 0;
}

SEC("kprobe/__x64_sys_openat")
int BPF_KPROBE_SYSCALL(openat_enter, int dfd, const char *pathname, int flags) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tid = (u32)pid_tgid;

    struct openat_arg oa = { .pathname_ptr = (__u64)pathname };
    bpf_map_update_elem(&openat_args, &tid, &oa, BPF_ANY);
    return 0;
}

SEC("kretprobe/__x64_sys_openat")
int BPF_KRETPROBE(openat_exit) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    int fd = PT_REGS_RC(ctx);
    if (fd < 0) {
        bpf_map_delete_elem(&openat_args, &tid);
        return 0;  /* openat failed */
    }

    struct openat_arg *oa = bpf_map_lookup_elem(&openat_args, &tid);
    if (!oa)
        return 0;

    /* Read pathname from user memory */
    struct fd_path_entry fpe = {};
    long r = bpf_probe_read_user_str(fpe.path, FPATH_LEN, (char *)oa->pathname_ptr);
    if (r <= 0) {
        bpf_map_delete_elem(&openat_args, &tid);
        return 0;
    }

    /* Store pathname keyed by {pid, fd} */
    struct fpk pfk = { .pid = pid, .fd = fd };
    bpf_map_update_elem(&fd_paths, &pfk, &fpe, BPF_ANY);

    if (r8_skip_internal_state_path(fpe.path)) {
        bpf_map_delete_elem(&openat_args, &tid);
        return 0;
    }

    /* R8: File-attach — check if the opened file's inode has a label.
     * If the inode carries a TOOL_CALL (or other) label, inherit it into
     * thread_tag[{pid, pid}] so that this process's subsequent syscalls
     * carry the label. This closes the delayed-effect attribution gap:
     * Agent writes script (R4 labels inode) → process opens script (R8
     * inherits label) → process's read/write/connect are attributed. */
    __u32 igen = 0, is_reg = 0;
    __u64 ino = resolve_fd_inode(fd, &igen, &is_reg);
    if (ino > 0 && is_reg) {
        /* Check inode_label for this inode */
        struct ikey ik0 = { .ino = ino, .slot = 0 };
        struct stag *inode_tag = bpf_map_lookup_elem(&inode_label, &ik0);
        if (!inode_tag) {
            /* Try slot 1 */
            struct ikey ik1 = { .ino = ino, .slot = 1 };
            inode_tag = bpf_map_lookup_elem(&inode_label, &ik1);
        }

        if (inode_tag) {
            /* Attach guard — defends against two pathologies that both
             * surface as wrong chain_id on downstream R3/R6 events:
             *
             *   (a) Chain regression within one agent.
             *       inode_label has no TTL for TOOL_CALL, so a file labeled
             *       on chain=N persists forever. When the agent advances to
             *       chain=N+k, reopening that file would otherwise let the
             *       stale label clobber the fresh stag back to chain=N,
             *       poisoning every subsequent fork/exec.
             *
             *   (b) Cross-session contamination across multiple agents.
             *       inode_label is keyed by inode only, so two openclaw
             *       processes touching a shared inode race to overwrite
             *       each other's tag.  Using det_pid (the session anchor
             *       stamped at R1 detection) as a session ID, we refuse to
             *       overwrite a process's stag with a label from a
             *       different session.
             *
             * Rules:
             *   - no pw_tag        → safe to adopt (untagged process)
             *   - different det_pid → foreign session, skip
             *   - inode.chain < pw.chain → stale, skip (never regress)
             *   - inode.chain > pw.chain OR inode.cls > pw.cls → upgrade
             *   - otherwise (already up-to-date) → no-op skip
             *
             * When a different chain is skipped, emit an observation-only R8
             * event with the process chain as chain_id and the file label's
             * chain as related_chain_id. That preserves cross-chain contact
             * without poisoning the process's active tag. */
            struct thash pw_key = { .pid = pid, .tid = pid };
            struct stag *pw_tag = bpf_map_lookup_elem(&thread_tag, &pw_key);
            int attach = 0;
            __u8 relation = R8_REL_NONE;
            if (!pw_tag) {
                attach = 1;
            } else if (inode_tag->det_pid != pw_tag->det_pid) {
                attach = 0;
                relation = R8_REL_FOREIGN_SESSION;
            } else if (inode_tag->chain_id < pw_tag->chain_id) {
                attach = 0;
                relation = R8_REL_STALE_CHAIN;
            } else if (inode_tag->chain_id > pw_tag->chain_id ||
                       inode_tag->cls > pw_tag->cls) {
                attach = 1;
            } else {
                relation = R8_REL_SAME_CHAIN_NOOP;
            }

            if (attach) {
                /* Write inode label to process-wide thread_tag */
                __u32 k0 = 0;
                struct stag_wrapper *sw = bpf_map_lookup_elem(&stag_scratch, &k0);
                if (sw) {
                    __builtin_memset(&sw->s, 0, sizeof(sw->s));
                    sw->s = *inode_tag;
                    sw->s.ts = bpf_ktime_get_ns();
                    bpf_map_update_elem(&thread_tag, &pw_key, &sw->s, BPF_ANY);
                }

                /* Emit R8 propagation event */
                struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
                if (pw) {
                    pe_clear(&pw->pe);
                    pw->pe.ts = bpf_ktime_get_ns();
                    pw->pe.rule = PROP_R8;
                    pw->pe.cls = inode_tag->cls;
                    pw->pe.ttl_cat = inode_tag->ttl_cat;
                    pw->pe.pid = pid;
                    pw->pe.tid = tid;
                    pe_fill_current_parent(&pw->pe);
                    pw->pe.role = inode_tag->role; pw->pe.tc = inode_tag->tc;
                    pw->pe.cnt = inode_tag->cnt; pw->pe.jr = inode_tag->jr;
                    pw->pe.mcp = inode_tag->mcp; pw->pe.tu = inode_tag->tu;
                    pw->pe.sr = inode_tag->sr;
                    pw->pe.fd = fd;
                    pw->pe.ino = ino;
                    pw->pe.igen = igen;
                    pw->pe.wcap = 0;
                    pw->pe.inode_cls = inode_tag->cls;
                    pw->pe.inode_ttl = inode_tag->ttl_cat;
                    pw->pe.argv_len = 0;
                    pw->pe.related_chain_id = 0;
                    pw->pe.related_det_pid = 0;
                    pw->pe.propagated = 1;
                    pw->pe.relation = R8_REL_NONE;
                    bpf_get_current_comm(&pw->pe.comm, sizeof(pw->pe.comm));
                    bpf_probe_read_kernel_str(pw->pe.fpath, FPATH_LEN, fpe.path);
                    pe_copy_ids(&pw->pe, inode_tag);
                    pe_stamp_event_id(&pw->pe);
                    emit_prop_event(ctx, &pw->pe);
                }
            } else if (pw_tag && inode_tag->chain_id != pw_tag->chain_id) {
                __u32 k0 = 0;
                struct pe_wrapper *pw = bpf_map_lookup_elem(&pe_scratch, &k0);
                if (pw) {
                    pe_clear(&pw->pe);
                    pw->pe.ts = bpf_ktime_get_ns();
                    pw->pe.rule = PROP_R8;
                    pw->pe.cls = pw_tag->cls;
                    pw->pe.ttl_cat = pw_tag->ttl_cat;
                    pw->pe.pid = pid;
                    pw->pe.tid = tid;
                    pe_fill_current_parent(&pw->pe);
                    pw->pe.role = pw_tag->role; pw->pe.tc = pw_tag->tc;
                    pw->pe.cnt = pw_tag->cnt; pw->pe.jr = pw_tag->jr;
                    pw->pe.mcp = pw_tag->mcp; pw->pe.tu = pw_tag->tu;
                    pw->pe.sr = pw_tag->sr;
                    pw->pe.fd = fd;
                    pw->pe.ino = ino;
                    pw->pe.igen = igen;
                    pw->pe.wcap = 0;
                    pw->pe.inode_cls = inode_tag->cls;
                    pw->pe.inode_ttl = inode_tag->ttl_cat;
                    pw->pe.argv_len = 0;
                    pw->pe.related_chain_id = inode_tag->chain_id;
                    pw->pe.related_det_pid = inode_tag->det_pid;
                    pw->pe.propagated = 0;
                    pw->pe.relation = relation;
                    bpf_get_current_comm(&pw->pe.comm, sizeof(pw->pe.comm));
                    bpf_probe_read_kernel_str(pw->pe.fpath, FPATH_LEN, fpe.path);
                    pe_copy_ids(&pw->pe, pw_tag);
                    pe_stamp_event_id(&pw->pe);
                    emit_prop_event(ctx, &pw->pe);
                }
            }
        }
    }

    bpf_map_delete_elem(&openat_args, &tid);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
