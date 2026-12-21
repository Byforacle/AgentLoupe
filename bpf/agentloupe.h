// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/* Copyright (c) 2026 The AgentLoupe Authors
 *
 * Types shared by the eBPF programs (agentloupe.bpf.c) and the user-space
 * collector (agentloupe.c).
 */
#ifndef __AGENTLOUPE_H
#define __AGENTLOUPE_H

/* Largest TLS payload copied per call. Claude Code/Bun writes a whole request
 * body in one SSL_write, so the cap has to cover large prompts. */
#define TLS_PAYLOAD_MAX (128 * 1024)
/* Ring buffer for TLS records. Streaming responses produce many small reads. */
#define TLS_RINGBUF_BYTES (64 * 1024 * 1024)
#define TASK_COMM_LEN 16

/* Capture scope, selected by the collector before load. */
enum capture_scope {
    SCOPE_NONE = 0,        /* refuse to emit TLS records */
    SCOPE_PID = 1,         /* one process (targ_pid) */
    SCOPE_UID = 2,         /* every process of one user (targ_uid) */
    SCOPE_TREE = 3,        /* a process tree seeded in scope_tgids */
    SCOPE_SYSTEM = 4,      /* explicit --system-wide */
};

/* Direction of a TLS record. */
enum tls_dir {
    TLS_DIR_READ = 0,
    TLS_DIR_WRITE = 1,
};

/* Semantic detection parameters */
#define SL 4096          // Prefix scan length for marker detection (must be power of 2)
#define SL_PLUS 4112     // SL + max_marker_len(16) + padding for bpf_probe_read_user

/* Semantic classification enum */
enum sem_cls {
    SEM_U  = 0,  // Unknown / unclassified
    SEM_P  = 1,  // Prompt (WRITE with role/content markers)
    SEM_R  = 2,  // Response (READ with role/content/stop_reason markers)
    SEM_T  = 3,  // Tool Call (READ with type:tool_use)
    SEM_M  = 4,  // MCP (jsonrpc found)
    SEM_MC = 5,  // MCP Call (jsonrpc + method found)
};

/* TTL categories for tag persistence (R7) */
#define TTL_SHORT_NS  60000000000ULL  // 60s for PROMPT/RESPONSE
#define TTL_LONG_NS   0ULL            // No expiry for TOOL_CALL (special: ttl_cat=1 means never expire)

/* ---- Tool-call instance identity fields ---- */
/* Sized from observed Anthropic API identifiers:
 *   tool_use_id  : "toolu_tool-<32hex>" = 43 chars  → 64-byte slot
 *   message_id   : "msg_<uuid>"          = 40 chars  → 48
 *   x-request-id : <uuid>                = 36 chars  → 40
 *   traceparent  : "00-<32hex>-<16hex>-01" = 55 chars → 60
 * TOOL_SLOTS=4 supports up to 4 concurrent tool_use blocks per turn; ring-replace oldest.
 *
 * chain_id is the primary correlation key — a 64-bit globally monotonic counter
 * allocated in-kernel on each PROMPT state transition (non-PROMPT → PROMPT).
 * Every event under the same chain — the PROMPT WRITE/SEND, RESPONSE READ
 * chunks, TOOL_CALL detection chunks, and all R3/R4/R5/R6/R8/R9 syscall
 * propagation events triggered by tools — carries the same chain_id, so a
 * single `jq 'select(.chain_id == N)'` reconstructs the full causal slice. */
#define TOOL_ID_LEN     64
#define MSG_ID_LEN      48
#define REQID_LEN       40
#define TRACE_LEN       60
#define TOOL_SLOTS      4

/* Propagation rule numbers */
enum prop_rule {
    PROP_R1 = 1,  // Thread-attach (detection creates tag)
    PROP_R3 = 3,  // Fork-inherit
    PROP_R4 = 4,  // Write-label (fd→inode)
    PROP_R5 = 5,  // Connect-label
    PROP_R6 = 6,  // Exec-inherit (dual-source)
    PROP_R8 = 8,  // File-attach (openat inherits inode label)
    PROP_R9 = 9,  // Read-label (read/pread under tagged thread/fd/inode)
    PROP_R10 = 10,// Close (fd lifecycle eviction; not emitted, internal only)
    PROP_R11 = 11,// Accept-label (accepted socket inherits listener/thread label)
    PROP_R12 = 12,// Net-send label (thread→socket on send/write)
    PROP_R13 = 13,// Net-recv label (socket→thread on recv/read)
    PROP_R14 = 14,// FD alias propagation (dup/fcntl copies socket alias)
};

/* Network propagation profile.
 * OFF keeps the noisy R11-R14 layer detached.
 * ACCEPT tracks accepted sockets only.
 * STATE attaches R12/R13/R14 but emits only when a tag actually changes state.
 * FULL emits every attached network propagation event and is mainly for debug. */
enum net_prop_mode {
    NET_PROP_OFF = 0,
    NET_PROP_ACCEPT = 1,
    NET_PROP_STATE = 2,
    NET_PROP_FULL = 3,
};

enum collector_stat_key {
    COLLECTOR_STAT_RINGBUF_DROPPED = 0,
    COLLECTOR_STAT_PERF_OUTPUT_FAILED = 1,
    COLLECTOR_STAT_MAX = 2,
};

/* R8 relation state.
 * R8_REL_NONE is used when the file label was actually propagated.
 * Non-zero values mean the process touched a labelled file but kept its
 * existing process-wide tag. */
enum r8_relation {
    R8_REL_NONE = 0,
    R8_REL_STALE_CHAIN = 1,
    R8_REL_FOREIGN_SESSION = 2,
    R8_REL_SAME_CHAIN_NOOP = 3,
    R8_REL_PARENT_CHAIN = 4,
};

/* ---- Tag structs ---- */

/* Thread tag map key: (pid, tid) */
struct thash {
    __u32 pid;
    __u32 tid;
};

/* Thread tag: stored on (pid,tid) and (pid,pid) for process-wide fallback.
 * Process-wide fallback bridges the libuv worker thread gap: SSL detection
 * fires on the main thread, but file writes / connects happen on libuv-worker
 * threads that have no exact (pid,tid) tag entry. */
struct stag {
    __u64 ts;                                  // Detection timestamp (TTL anchor)
    __u64 chain_id;                            // Global monotonic per-PROMPT id
    __u64 tool_ts[TOOL_SLOTS];                 // Per-slot timestamp (ring eviction picks oldest)
    __u8  cls;                                 // SEM_P/SEM_R/SEM_T/SEM_M/SEM_MC
    __u8  ttl_cat;                             // 0=short(60s TTL), 1=long(no expiry)
    __u8  role, tc, cnt, jr, mcp, tu, sr;      // Marker flags from prefix scan
    __u8  tool_head;                           // Next ring slot to fill (0..TOOL_SLOTS-1)
    __u8  tool_active_mask;                    // bit i = slot i populated
    __u8  _pad0[3];                            // Pad to 4-align det_pid
    __u32 det_pid;                             // PID where detection happened
    __u8  tool_ids[TOOL_SLOTS][TOOL_ID_LEN];   // Up to N active tool_use IDs
    __u8  msg_id[MSG_ID_LEN];                  // Anthropic message id
    __u8  req_id[REQID_LEN];                   // x-request-id header
    __u8  traceparent[TRACE_LEN];              // W3C traceparent header
};
/* Approx 472 bytes — well within BPF HASH map value limit; thread_tag holds 4096 entries ≈ 2 MB. */

/* Inode label map key: (inode_number, slot) — 3 slots per inode */
struct ikey {
    __u64 ino;
    __u32 slot;
    __u32 _pad;   /* explicit so key initializers zero it: map keys compare all bytes */
};

/* Socket label map key: (pid, fd) */
struct skey {
    __u32 pid;
    __u32 fd;
};

/* Stable-enough socket identity for one collector run.
 * sk_ptr is the kernel struct sock address and is used as the primary key.
 * The remaining fields are metadata for attribution and stale-key defense. */
struct sock_key {
    __u64 sk_ptr;
    __u32 netns;
    __u16 family;
    __u16 proto;
    __u32 saddr4;
    __u32 daddr4;
    __u8  saddr6[16];
    __u8  daddr6[16];
    __u16 sport;
    __u16 dport;
    __u32 _pad;   /* explicit tail padding, zeroed by initializers */
};

/* Directional 5-tuple without the process-local sock pointer.
 * Used to bridge labels across a network boundary: client-side connect/send
 * labels the forward and reverse flow, then the server-side accepted socket
 * can recover the tag by its local view of the same tuple. */
struct flow_key {
    __u32 netns;
    __u16 family;
    __u16 proto;
    __u32 saddr4;
    __u32 daddr4;
    __u8  saddr6[16];
    __u8  daddr6[16];
    __u16 sport;
    __u16 dport;
};

struct fd_sock_entry {
    struct sock_key sk;
};

struct net_arg {
    __s32 fd;
    __u64 buf_ptr;
    __u64 len;
    struct sock_key sk;
    __u8 is_sock;
};

struct connect_arg {
    __s32 fd;
    struct sock_key user_sk;
    __u8 has_user_sk;
};

struct dup_arg {
    __s32 oldfd;
    __s32 newfd;
};

/* ---- Propagation event output ---- */

#define FPATH_LEN 128
#define WBUF_LEN  512
#define ARGV_LEN  256

struct prop_evt {
    __u64 ts;         // Timestamp
    __u8  rule;       // PROP_R1/R3/R4/R5/R6/R8/R9
    __u8  cls;        // Classification of the propagated tag
    __u8  ttl_cat;    // TTL category
    __u32 pid;        // Process ID
    __u32 tid;        // Thread ID
    __u32 ppid;       // Parent PID (for R3/R6)
    __u32 ptid;       // Parent TID (for R3/R6)
    // Marker flags of the tag
    __u8  role, tc, cnt, jr, mcp, tu, sr;
    __u8  _pad[1];
    // Process comm (command name)
    __u8  comm[TASK_COMM_LEN];  // 16 bytes
    // R4-specific: file info
    __s32 fd;         // File descriptor (R4)
    __u64 ino;        // Inode number (R4/R6)
    __u32 igen;       // Inode generation (R4/R6 stale detection)
    __u8  fpath[FPATH_LEN]; // File path (R4) or executable path (R6)
    __u8  wbuf[WBUF_LEN];   // Write buffer content (R4) or read buffer (R9)
    __u32 wcap;       // Bytes captured in wbuf
    // R6-specific: dual-source inheritance + cmdline
    __u8  inode_cls;  // Classification from inode_label (source-b)
    __u8  inode_ttl;  // TTL category from inode_label
    __u8  argv_buf[ARGV_LEN]; // Full cmdline from mm->arg_start (R6)
    __u32 argv_len;   // Bytes captured in argv_buf
    // ---- Correlation fields (copied from the triggering tag) ----
    __u64 event_id;                              // Global monotonic event counter
    __u64 chain_id;                              // Global monotonic per-PROMPT id (the primary correlation key)
    __u8  tool_active_mask;                      // bit i = tool_ids[i] valid
    __u8  _pad2[7];
    __u8  tool_ids[TOOL_SLOTS][TOOL_ID_LEN];     // Active tool_use IDs
    __u8  msg_id[MSG_ID_LEN];
    __u8  req_id[REQID_LEN];
    __u8  traceparent[TRACE_LEN];
    __u32 det_pid;                               // PID/session anchor where detection happened
    // ---- Network propagation metadata (R5/R11/R12/R13/R14) ----
    __u64 sock_ptr;
    __u32 netns;
    __u16 family;
    __u16 proto;
    __u8  net_dir;       // 0=none, 1=connect, 2=accept, 3=send, 4=recv, 5=alias
    __u8  payload_sampled;
    __s32 net_ret;
    __u32 net_bytes;
    __u32 saddr4;
    __u32 daddr4;
    __u8  saddr6[16];
    __u8  daddr6[16];
    __u16 sport;
    __u16 dport;
    __s32 src_fd;
    __s32 dst_fd;
    // ---- R8 relation metadata ----
    __u64 related_chain_id;  // Labelled file's chain when it differs from the process chain
    __u32 related_det_pid;   // Labelled file's detection/session anchor
    __u8  propagated;        // 1=thread_tag was updated, 0=observation only
    __u8  relation;          // enum r8_relation
    __u8  _pad3[2];
};

/* ---- Intermediate storage for syscall tracking ---- */

/* fd_arg: stores write syscall parameters between entry and return */
struct fd_arg {
    __s32 fd;
    __u64 buf_ptr;
    __u64 ino;      /* Pre-resolved inode number (0 if not a regular file) */
    __u32 igen;     /* Pre-resolved inode generation */
    __u32 is_reg;   /* 1 if fd points to a regular file, 0 otherwise */
};

/* fd_path_entry: pathname stored from openat tracking */
struct fd_path_entry {
    __u8 path[FPATH_LEN];
};

/* fd_path_key: key for fd_paths map, avoids (pid<<16)|fd overflow for large PIDs */
struct fpk {
    __u32 pid;
    __s32 fd;
};

/* openat_arg: stores openat pathname pointer between entry and return */
struct openat_arg {
    __u64 pathname_ptr;
};

/* ---- TLS record: one completed SSL read or write ----
 * Fixed header first, then the semantic fields filled by detect_semantics(),
 * then the payload copy. `captured` is the number of payload bytes that were
 * copied; it is zero when payload capture is disabled or the copy failed. */
struct tls_record {
    __u64 ts_ns;            /* CLOCK_MONOTONIC at return from the TLS call */
    __u64 latency_ns;       /* time spent inside the TLS call */
    __u32 pid;              /* thread group id */
    __u32 tid;
    __u32 uid;
    __u32 size;             /* bytes the TLS call reported */
    __u32 captured;         /* bytes copied into payload[] */
    __u8  dir;              /* enum tls_dir */
    __u8  _pad0[3];
    char  comm[TASK_COMM_LEN];
    /* Semantic classification (in-kernel marker detection) */
    __u8 cls;               /* enum sem_cls */
    __u8 role, tc, cnt, jr, mcp, tu, sr;
    /* Correlation fields copied from the thread/stream tag */
    __u8  tool_active_mask;
    __u8  _pad1[7];
    __u64 event_id;
    __u64 chain_id;
    __u8  tool_ids[TOOL_SLOTS][TOOL_ID_LEN];
    __u8  msg_id[MSG_ID_LEN];
    __u8  req_id[REQID_LEN];
    __u8  traceparent[TRACE_LEN];
    __u8  payload[TLS_PAYLOAD_MAX];
};

#endif /* __AGENTLOUPE_H */
