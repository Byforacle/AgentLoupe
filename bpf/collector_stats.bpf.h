// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/* Copyright (c) 2026 The AgentLoupe Authors */
#ifndef __AGENTLOUPE_COLLECTOR_STATS_BPF_H
#define __AGENTLOUPE_COLLECTOR_STATS_BPF_H

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, COLLECTOR_STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} collector_stats SEC(".maps");

static __always_inline void count_collector_stat(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&collector_stats, &key);
    if (value)
        (*value)++;
}

static __always_inline void emit_prop_event(void *ctx, struct prop_evt *event)
{
    long result = bpf_perf_event_output(
        ctx, &ev_perf, BPF_F_CURRENT_CPU, event, sizeof(*event));
    if (result)
        count_collector_stat(COLLECTOR_STAT_PERF_OUTPUT_FAILED);
}

#endif /* __AGENTLOUPE_COLLECTOR_STATS_BPF_H */
