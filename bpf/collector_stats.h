// SPDX-License-Identifier: Apache-2.0
/* Copyright (c) 2026 The AgentLoupe Authors */
#ifndef __AGENTLOUPE_COLLECTOR_STATS_H
#define __AGENTLOUPE_COLLECTOR_STATS_H

static __u64 perf_buffer_lost_total;

struct collector_stats_reader {
	int map_fd;
	int ncpus;
	__u64 *percpu_values;
	__u64 last_ringbuf_dropped;
	__u64 last_perf_output_failed;
	__u64 last_perf_buffer_lost;
	bool initialized;
};

static void handle_prop_lost(void *ctx, int cpu, __u64 lost_cnt)
{
	(void)ctx;
	(void)cpu;
	perf_buffer_lost_total += lost_cnt;
}

static bool read_collector_stat(struct collector_stats_reader *reader,
				       __u32 key, __u64 *total)
{
	if (!reader || reader->map_fd < 0 || reader->ncpus <= 0 ||
	    !reader->percpu_values || !total)
		return false;

	memset(reader->percpu_values, 0,
	       (size_t)reader->ncpus * sizeof(*reader->percpu_values));
	if (bpf_map_lookup_elem(reader->map_fd, &key, reader->percpu_values) != 0)
		return false;

	*total = 0;
	for (int i = 0; i < reader->ncpus; i++)
		*total += reader->percpu_values[i];
	return true;
}

static void report_collector_stats(struct collector_stats_reader *reader,
				   bool force)
{
	__u64 ringbuf_dropped = 0;
	__u64 perf_output_failed = 0;
	if (!read_collector_stat(reader, COLLECTOR_STAT_RINGBUF_DROPPED,
				 &ringbuf_dropped) ||
	    !read_collector_stat(reader, COLLECTOR_STAT_PERF_OUTPUT_FAILED,
				 &perf_output_failed))
		return;

	if (!force && reader->initialized &&
	    ringbuf_dropped == reader->last_ringbuf_dropped &&
	    perf_output_failed == reader->last_perf_output_failed &&
	    perf_buffer_lost_total == reader->last_perf_buffer_lost)
		return;

	fprintf(stderr,
		"AGENTLOUPE_STATS ringbuf_dropped=%llu perf_output_failed=%llu perf_buffer_lost=%llu\n",
		(unsigned long long)ringbuf_dropped,
		(unsigned long long)perf_output_failed,
		(unsigned long long)perf_buffer_lost_total);
	reader->last_ringbuf_dropped = ringbuf_dropped;
	reader->last_perf_output_failed = perf_output_failed;
	reader->last_perf_buffer_lost = perf_buffer_lost_total;
	reader->initialized = true;
}

#endif /* __AGENTLOUPE_COLLECTOR_STATS_H */
