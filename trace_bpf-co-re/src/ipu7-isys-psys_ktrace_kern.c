/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * IPU7 PSYS tracing: kprobes on the IPU7 PSYS firmware graph/task API and on
 * the FW event handlers, reported with bpf_trace_printk() in the Catapult
 * (trace-viewer) text format:
 *   graph_ent / graph_ret : function entry and exit
 *   B / E                 : slices (FW graph FSM, in-flight tasks per node)
 *   A                     : annotations (errors)
 *   C                     : counters
 *
 * See ipu6-isys-psys_ktrace_kern.c for the IPU6 flavour.
 */
#include <asm-generic/errno-base.h>

#include "ipu7-isys_ktrace_kern.c"
#include "bpf-ipu7-psys-defs.h"

struct ipu7_psys_state g_psys = {
	.dev_first = true,
	.graph_first = { true, true, true, true, true, true, true, true },
};

static const char *ipu7_psys_graph_state_name(int state)
{
	if (state < 0 || state >= N_IPU7_PSYS_GRAPH_STATE)
		state = IPU7_PSYS_GRAPH_STATE_CLOSED;
	return ipu7_psys_graph_state_str[state];
}

/*
 * One FSM track per graph_id, mirroring the ipu7_msg_graph_state kept by the
 * PSYS driver: close the previous state slice, open the new one.
 */
static __always_inline void ipu7_psys_graph_fsm(u8 graph_id, int next)
{
	u8 prev;

	if (graph_id >= IPU7_PSYS_MAX_GRAPHS)
		return;
	/* masked as well: the verifier loses the range above after a reload */
	graph_id &= IPU7_PSYS_MAX_GRAPHS - 1;

	prev = g_psys.graph_state[graph_id];
	if (!g_psys.graph_first[graph_id]) {
		if (prev == next)
			return;
		bpf_printk("E|ipu_fw_psys/fsm%u;/dev ipu7|%s||ipu7-trace",
			   graph_id, ipu7_psys_graph_state_name(prev));
	}
	bpf_printk("B|ipu_fw_psys/fsm%u;/dev ipu7|%s||ipu7-trace",
		   graph_id, ipu7_psys_graph_state_name(next));

	g_psys.graph_first[graph_id] = false;
	g_psys.graph_state[graph_id] = next;
}

/*
 * Firmware device (PSYS subsystem) open / close
 */
SEC("kprobe/ipu7_fw_psys_open")
int BPF_KPROBE(ipu7_fw_psys_open_entry, struct ipu7_psys___local *psys)
{
	bpf_printk("graph_ent func=ipu7_fw_psys_open args=");
	bpf_printk("B|ipu_fw_psys;/dev ipu7|DEV_OPEN||ipu7-trace");
	return 0;
}

SEC("kretprobe/ipu7_fw_psys_open")
int BPF_KRETPROBE(ipu7_fw_psys_open_exit, int ret)
{
	bpf_printk("E|ipu_fw_psys;/dev ipu7|DEV_OPEN|ret=%d|ipu7-trace", ret);
	bpf_printk("graph_ret func=ipu7_fw_psys_open ret=%d", ret);
	return 0;
}

SEC("kprobe/ipu7_fw_psys_close")
int BPF_KPROBE(ipu7_fw_psys_close_entry, struct ipu7_psys___local *psys)
{
	bpf_printk("graph_ent func=ipu7_fw_psys_close args=");
	bpf_printk("B|ipu_fw_psys;/dev ipu7|DEV_CLOSE||ipu7-trace");
	return 0;
}

SEC("kretprobe/ipu7_fw_psys_close")
int BPF_KRETPROBE(ipu7_fw_psys_close_exit)
{
	bpf_printk("E|ipu_fw_psys;/dev ipu7|DEV_CLOSE||ipu7-trace");
	bpf_printk("graph_ret func=ipu7_fw_psys_close ret=0");
	return 0;
}

/*
 * Graph (pipeline) open: request sent to the FW, the answer comes with
 * ipu7_psys_handle_graph_open_ack().
 */
SEC("kprobe/ipu7_fw_psys_graph_open")
int BPF_KPROBE(ipu7_fw_psys_graph_open_entry,
	       const struct ipu_psys_graph_info___local *graph,
	       struct ipu7_psys___local *psys,
	       struct ipu7_psys_stream___local *ip)
{
	u8 graph_id = 0;
	u8 num_nodes = 0;

	BPF_CORE_READ_INTO(&graph_id, ip, graph_id);
	BPF_CORE_READ_INTO(&num_nodes, graph, num_nodes);

	if (LINUX_KERNEL_VERSION > KERNEL_VERSION(5, 19, 0))
		bpf_vprintk("graph_ent func=ipu7_fw_psys_graph_open args=graph_id=%u;num_nodes=%u",
			    graph_id, num_nodes);
	else
		bpf_printk("graph_ent func=ipu7_fw_psys_graph_open args=graph_id=%u;num_nodes=%u",
			   graph_id, num_nodes);

	ipu7_psys_graph_fsm(graph_id, IPU7_PSYS_GRAPH_STATE_OPEN_WAIT);
	return 0;
}

SEC("kretprobe/ipu7_fw_psys_graph_open")
int BPF_KRETPROBE(ipu7_fw_psys_graph_open_exit, int ret)
{
	bpf_printk("graph_ret func=ipu7_fw_psys_graph_open ret=%d", ret);
	return 0;
}

static __always_inline void ipu7_psys_graph_open_ack(const void *buffer)
{
	struct ipu7_msg_graph_open_ack___local *ack = (void *)buffer;
	u8 graph_id = 0;
	u32 err_group = 0, err_code = 0;

	BPF_CORE_READ_INTO(&graph_id, ack, graph_id);
	BPF_CORE_READ_INTO(&err_group, ack, header.err.err_group);
	BPF_CORE_READ_INTO(&err_code, ack, header.err.err_code);

	if (LINUX_KERNEL_VERSION > KERNEL_VERSION(5, 19, 0))
		bpf_vprintk("graph_ent func=ipu7_psys_handle_graph_open_ack args=graph_id=%u;err=%u:%u",
			    graph_id, err_group, err_code);
	else
		bpf_printk("graph_ent func=ipu7_psys_handle_graph_open_ack args=graph_id=%u;err=%u:%u",
			   graph_id, err_group, err_code);

	if (err_group || err_code)
		bpf_vprintk("A|ipu_fw_psys;/dev ipu7|GRAPH_OPEN_ACK|graph_id=%u;err_group=%u;err_code=%u|ipu7-trace",
			   graph_id, err_group, err_code);

	ipu7_psys_graph_fsm(graph_id, IPU7_PSYS_GRAPH_STATE_OPEN);
	bpf_printk("graph_ret func=ipu7_psys_handle_graph_open_ack ret=0");
}

/*
 * Graph close
 */
SEC("kprobe/ipu7_fw_psys_graph_close")
int BPF_KPROBE(ipu7_fw_psys_graph_close_entry, u8 graph_id,
	       struct ipu7_psys___local *psys)
{
	bpf_printk("graph_ent func=ipu7_fw_psys_graph_close args=graph_id=%u",
		   graph_id);
	ipu7_psys_graph_fsm(graph_id, IPU7_PSYS_GRAPH_STATE_CLOSE_WAIT);
	return 0;
}

SEC("kretprobe/ipu7_fw_psys_graph_close")
int BPF_KRETPROBE(ipu7_fw_psys_graph_close_exit, int ret)
{
	bpf_printk("graph_ret func=ipu7_fw_psys_graph_close ret=%d", ret);
	return 0;
}

static __always_inline void ipu7_psys_graph_close_ack(void *buffer)
{
	struct ipu7_msg_graph_close_ack___local *ack = buffer;
	u8 graph_id = 0;
	u32 err_group = 0, err_code = 0;

	BPF_CORE_READ_INTO(&graph_id, ack, graph_id);
	BPF_CORE_READ_INTO(&err_group, ack, header.err.err_group);
	BPF_CORE_READ_INTO(&err_code, ack, header.err.err_code);

	if (LINUX_KERNEL_VERSION > KERNEL_VERSION(5, 19, 0))
		bpf_vprintk("graph_ent func=ipu7_psys_handle_graph_close_ack args=graph_id=%u;err=%u:%u",
			    graph_id, err_group, err_code);
	else
		bpf_printk("graph_ent func=ipu7_psys_handle_graph_close_ack args=graph_id=%u;err=%u:%u",
			   graph_id, err_group, err_code);

	if (err_group || err_code)
		bpf_vprintk("A|ipu_fw_psys;/dev ipu7|GRAPH_CLOSE_ACK|graph_id=%u;err_group=%u;err_code=%u|ipu7-trace",
			   graph_id, err_group, err_code);

	ipu7_psys_graph_fsm(graph_id, IPU7_PSYS_GRAPH_STATE_CLOSED);
	bpf_printk("graph_ret func=ipu7_psys_handle_graph_close_ack ret=0");
}

/* task request arguments, kept from the entry probe to the exit probe */
struct ipu7_psys_task_key {
	u8 graph_id;
	u8 node_ctx_id;
	u8 frame_id;
	u8 term_buf_count;
	u64 tq;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u64);
	__type(value, struct ipu7_psys_task_key);
} ipu7_psys_task_args SEC(".maps");

/*
 * The terminal buffers of a task are term<t>_<name> B/E subslices nested in
 * the TASK slice of the ipu_fw_psys/graph<g>_node<n> track, from the task
 * request to the TASK_DONE ack: they open after the TASK B and all close before
 * the TASK E, so they stay inside it while the tasks of a node do not overlap.
 * Only the final image of the last node is also reported, as an
 * ipu7_psys_qbuf/ipu7_psys_dqbuf pair (a /dev/ipu7-psys0 VB2 buffer indexed by
 * its dma-buf fd). The time since the raw frame was fed to the first node is its
 * timestamp. The frame latency counter spans LBFF_RAW_IN start to BBPS_TNR_YUV end. The terminal ids are those of the firmware process
 * group of the AR0234.IPU75XA.xml graph.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, u32);
	__type(value, u8);
} ipu7_psys_term_count SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, u32);
	__type(value, u64);
} ipu7_psys_frame_start SEC(".maps");

#define IPU7_PSYS_TERM_KEY(g, n, f) (((u32)(g) << 16) | ((u32)(n) << 8) | (f))
#define IPU7_PSYS_RAW_IN_NODE		0
#define IPU7_PSYS_RAW_IN_TERM		5
#define IPU7_PSYS_LATENCY_END_NODE	1
#define IPU7_PSYS_LATENCY_END_TERM	10
#define IPU7_PSYS_IMAGE_OUT_NODE	1
#define IPU7_PSYS_IMAGE_OUT_TERM	14

#define IPU7_PSYS_NAMED_NODES	2
#define IPU7_PSYS_NAME_LEN	20

/* inferred entries: from the buffer sizes and the fds shared between terminals */
static const char ipu7_psys_term_names[IPU7_PSYS_NAMED_NODES][IPU7_PSYS_MAX_TERMS][IPU7_PSYS_NAME_LEN] = {
	[0][0] = "LBFF_PARAM_STATS", [0][1] = "LBFF_PARAM_STATS",
	[0][2] = "LBFF_PARAM_STATS", [0][5] = "LBFF_RAW_IN",
	[0][8] = "LBFF_PARAM_STATS", [0][10] = "LBFF_AE_HIST_OUT",
	[0][11] = "LBFF_PARAM_STATS", [0][12] = "LBFF_PARAM_STATS",
	[0][13] = "LBFF_PARAM_STATS", [0][18] = "LBFF_TNR_SCALE_OUT",
	[0][19] = "LBFF_IMAGE_OUT",
	[1][0] = "BBPS_PARAM_STATS", [1][1] = "BBPS_PARAM_STATS",
	[1][2] = "BBPS_PARAM_STATS", [1][3] = "BBPS_PARAM_STATS",
	[1][5] = "BBPS_TNR_FP", [1][6] = "BBPS_TNR_SCALE",
	[1][7] = "BBPS_TNR_SCALE_IN", [1][8] = "BBPS_TNR_SCALE",
	[1][9] = "BBPS_IMAGE_IN", [1][10] = "BBPS_TNR_YUV",
	[1][11] = "BBPS_TNR_SCALE", [1][12] = "BBPS_TNR_YUV",
	[1][13] = "BBPS_TNR_FP", [1][14] = "BBPS_IMAGE_MP_OUT",
};

static __always_inline const char *ipu7_psys_term_name(u8 node, u8 term)
{
	u32 idx = (u32)node * IPU7_PSYS_MAX_TERMS + term;
	const char (*names)[IPU7_PSYS_NAME_LEN] =
		(const char (*)[IPU7_PSYS_NAME_LEN])ipu7_psys_term_names;

	/* keep the compiler from folding the check away from the access */
	asm volatile("" : "+r"(idx));
	if (node >= IPU7_PSYS_NAMED_NODES || term >= IPU7_PSYS_MAX_TERMS ||
	    idx >= IPU7_PSYS_NAMED_NODES * IPU7_PSYS_MAX_TERMS)
		return "TERM";
	return names[idx][0] ? names[idx] : "TERM";
}

/*
 * Terminals shown as slices: the data path ones individually, and one lead
 * terminal for each group of parameter/statistics or TNR history buffers
 * (which all start and end together), to keep the timeline readable.
 */
#define IPU7_BIT(n)	(1U << (n))
#define IPU7_PSYS_SHOWN_NODE0	(IPU7_BIT(0) | IPU7_BIT(5) | IPU7_BIT(10) | IPU7_BIT(18) | IPU7_BIT(19))
#define IPU7_PSYS_SHOWN_NODE1	(IPU7_BIT(0) | IPU7_BIT(5) | IPU7_BIT(6) | IPU7_BIT(7) | IPU7_BIT(9) | \
				 IPU7_BIT(10) | IPU7_BIT(14))

#define IPU7_PSYS_MODE_QUEUE	1
#define IPU7_PSYS_MODE_SLICES	2
#define IPU7_PSYS_MODE_RECORDS	4

/* ids = graph_id | node_ctx_id << 8 | frame_id << 16 */
static __noinline void ipu7_psys_one_term(u32 mode,
	const struct ipu_psys_task_queue___local *tq, u32 i, u32 ids)
{
	u8 graph_id = ids & 0xff, node_ctx_id = (ids >> 8) & 0xff;
	u8 frame_id = (ids >> 16) & 0xff, term_id = 0;
	bool queue = mode & IPU7_PSYS_MODE_QUEUE;
	u32 fkey = IPU7_PSYS_TERM_KEY(graph_id, 0, frame_id);
	u32 bytes_used = 0, shown;
	const char *name;
	int fd = 0;

	if (i >= IPU7_PSYS_MAX_TERMS)
		return;
	BPF_CORE_READ_INTO(&term_id, tq, task_buffers[i].term_id);
	BPF_CORE_READ_INTO(&fd, tq, task_buffers[i].term_buf.base.fd);
	BPF_CORE_READ_INTO(&bytes_used, tq, task_buffers[i].term_buf.bytes_used);
	name = ipu7_psys_term_name(node_ctx_id, term_id);
	shown = node_ctx_id == 0 ? IPU7_PSYS_SHOWN_NODE0 :
		node_ctx_id == 1 ? IPU7_PSYS_SHOWN_NODE1 : 0;

	if ((mode & IPU7_PSYS_MODE_SLICES) && term_id < 32 &&
	    (shown & IPU7_BIT(term_id))) {
		if (queue)
			bpf_vprintk("B|ipu_fw_psys/graph%u_node%u;/dev ipu7|term%02u_%s|term=%u;frame_id=%u;fd=%d;bytesused=%u|ipu7-trace",
				    graph_id, node_ctx_id, term_id, name,
				    term_id, frame_id, fd, bytes_used);
		else
			bpf_vprintk("E|ipu_fw_psys/graph%u_node%u;/dev ipu7|term%02u_%s|term=%u;frame_id=%u|ipu7-trace",
				    graph_id, node_ctx_id, term_id, name,
				    term_id, frame_id);
	}

	if (!(mode & IPU7_PSYS_MODE_RECORDS))
		return;

	if (node_ctx_id == IPU7_PSYS_RAW_IN_NODE &&
	    term_id == IPU7_PSYS_RAW_IN_TERM && queue) {
		u64 now = bpf_ktime_get_ns();

		bpf_map_update_elem(&ipu7_psys_frame_start, &fkey, &now,
				    BPF_ANY);
	} else if (node_ctx_id == IPU7_PSYS_LATENCY_END_NODE &&
		   term_id == IPU7_PSYS_LATENCY_END_TERM && !queue) {
		u64 *start = bpf_map_lookup_elem(&ipu7_psys_frame_start, &fkey);

		/* frame latency : LBFF_RAW_IN slice start to BBPS_TNR_YUV
		 * slice end of the same frame_id; the start is kept for the
		 * image_mp dqbuf */
		if (start)
			bpf_printk("C|ipu_fw_psys;/dev ipu7|psys_frame_latency/us|%llu|ipu7-trace",
				   (bpf_ktime_get_ns() - *start) / 1000);
	} else if (node_ctx_id == IPU7_PSYS_IMAGE_OUT_NODE &&
		   term_id == IPU7_PSYS_IMAGE_OUT_TERM && queue) {
		/* queue time of the image_mp VB2 buffer, so that the dqbuf
		 * is drawn even by viewers without the PSYS dqbuf age support */
		bpf_vprintk("ipu7_psys_qbuf: minor = 0, index = %d, type = PSYS_NODE%u_TERM%u, bytesused = %u, flags = MAPPED|QUEUED, field = NONE, timestamp = 0, timecode = { type = 0x0 }, sequence = %u",
			    fd, node_ctx_id, term_id, bytes_used, frame_id);
	} else if (node_ctx_id == IPU7_PSYS_IMAGE_OUT_NODE &&
		   term_id == IPU7_PSYS_IMAGE_OUT_TERM && !queue) {
		u64 *start = bpf_map_lookup_elem(&ipu7_psys_frame_start, &fkey);
		u64 us = 0;

		/* the dqbuf timestamp carries the frame latency, the viewer
		 * uses it as the buffer queue time */
		if (start) {
			us = (bpf_ktime_get_ns() - *start) / 1000;
			bpf_map_delete_elem(&ipu7_psys_frame_start, &fkey);
		}
		bpf_vprintk("ipu7_psys_dqbuf: minor = 0, index = %d, type = PSYS_NODE%u_TERM%u, bytesused = %u, flags = MAPPED, field = NONE, timestamp = %llu, timecode = { type = 0x0 }, sequence = %u",
			    fd, node_ctx_id, term_id, bytes_used, us,
			    frame_id);
	}
}

static __always_inline void ipu7_psys_output_bufs(bool queue, bool slices,
	bool records, const struct ipu_psys_task_queue___local *tq, u8 graph_id,
	u8 node_ctx_id, u8 frame_id, u8 count)
{
	u32 mode = (queue ? IPU7_PSYS_MODE_QUEUE : 0) |
		   (slices ? IPU7_PSYS_MODE_SLICES : 0) |
		   (records ? IPU7_PSYS_MODE_RECORDS : 0);
	u32 ids = graph_id | node_ctx_id << 8 | frame_id << 16;
	int i;

	if (!tq)
		return;

	/* Only the first term_buf_count entries are valid */
	for (i = 0; i < IPU7_PSYS_MAX_TERMS && i < count; i++)
		ipu7_psys_one_term(mode, tq, i, ids);
}

/*
 * Task request: one slice per (graph, node) track, from the request sent to
 * the FW until the matching TASK_DONE ack. The FW completes the requests of a
 * node in order, so B/E stay properly nested.
 */
SEC("kprobe/ipu7_fw_psys_task_request")
int BPF_KPROBE(ipu7_fw_psys_task_request_entry,
	       const struct ipu_psys_task_request___local *task,
	       struct ipu7_psys_stream___local *ip,
	       struct ipu_psys_task_queue___local *tq,
	       struct ipu7_psys___local *psys)
{
	u8 graph_id = 0, node_ctx_id = 0, frame_id = 0, term_buf_count = 0;

	BPF_CORE_READ_INTO(&graph_id, task, graph_id);
	BPF_CORE_READ_INTO(&node_ctx_id, task, node_ctx_id);
	BPF_CORE_READ_INTO(&frame_id, task, frame_id);
	BPF_CORE_READ_INTO(&term_buf_count, task, term_buf_count);

	if (LINUX_KERNEL_VERSION > KERNEL_VERSION(5, 19, 0))
		bpf_vprintk("graph_ent func=ipu7_fw_psys_task_request args=graph_id=%u;node=%u;frame_id=%u;terms=%u",
			    graph_id, node_ctx_id, frame_id, term_buf_count);
	else
		bpf_printk("graph_ent func=ipu7_fw_psys_task_request args=graph_id=%u;node=%u;frame_id=%u",
			   graph_id, node_ctx_id, frame_id);

	if (graph_id < IPU7_PSYS_MAX_GRAPHS &&
	    node_ctx_id < IPU7_PSYS_MAX_GRAPH_NODES) {
		u64 id = bpf_get_current_pid_tgid();
		struct ipu7_psys_task_key key = {
			.graph_id = graph_id,
			.node_ctx_id = node_ctx_id,
			.frame_id = frame_id,
			.term_buf_count = term_buf_count,
			.tq = (u64)tq,
		};

		bpf_map_update_elem(&ipu7_psys_task_args, &id, &key, BPF_ANY);
		g_psys.inflight[IPU7_PSYS_INFLIGHT_IDX(graph_id, node_ctx_id)]++;
		g_psys.inflight_total++;
		bpf_printk("B|ipu_fw_psys/graph%u_node%u;/dev ipu7|TASK|frame_id=%u|ipu7-trace",
			   graph_id, node_ctx_id, frame_id);
		bpf_printk("C|ipu_fw_psys;/dev ipu7|psys_tasks_inflight/count|%d|ipu7-trace",
			   g_psys.inflight_total);
		{
			u32 tkey = IPU7_PSYS_TERM_KEY(graph_id, node_ctx_id, frame_id);

			bpf_map_update_elem(&ipu7_psys_term_count, &tkey,
					    &term_buf_count, BPF_ANY);
			ipu7_psys_output_bufs(true, true, true, tq, graph_id,
					      node_ctx_id, frame_id,
					      term_buf_count);
		}
	}
	return 0;
}

SEC("kretprobe/ipu7_fw_psys_task_request")
int BPF_KRETPROBE(ipu7_fw_psys_task_request_exit, int ret)
{
	u64 id = bpf_get_current_pid_tgid();
	struct ipu7_psys_task_key *key;

	bpf_printk("graph_ret func=ipu7_fw_psys_task_request ret=%d", ret);

	key = bpf_map_lookup_elem(&ipu7_psys_task_args, &id);
	if (!key)
		return 0;

	/* not sent to the FW: no TASK_DONE will ever close the slice */
	if (ret && key->graph_id < IPU7_PSYS_MAX_GRAPHS &&
	    key->node_ctx_id < IPU7_PSYS_MAX_GRAPH_NODES) {
		g_psys.inflight[IPU7_PSYS_INFLIGHT_IDX(key->graph_id, key->node_ctx_id)]--;
		g_psys.inflight_total--;
		u32 tkey = IPU7_PSYS_TERM_KEY(key->graph_id, key->node_ctx_id,
					      key->frame_id);

		ipu7_psys_output_bufs(false, true, false, (void *)key->tq,
				      key->graph_id, key->node_ctx_id,
				      key->frame_id, key->term_buf_count);
		bpf_map_delete_elem(&ipu7_psys_term_count, &tkey);
		bpf_printk("E|ipu_fw_psys/graph%u_node%u;/dev ipu7|TASK|ret=%d|ipu7-trace",
			   key->graph_id, key->node_ctx_id, ret);
		bpf_printk("C|ipu_fw_psys;/dev ipu7|psys_tasks_inflight/count|%d|ipu7-trace",
			   g_psys.inflight_total);
	}
	bpf_map_delete_elem(&ipu7_psys_task_args, &id);
	return 0;
}

static __always_inline void ipu7_psys_task_done(void *buffer, u32 error)
{
	struct ipu7_msg_task_done___local *done = buffer;
	struct ipu_psys_task_queue___local *tq = NULL;
	u8 graph_id = 0, node_ctx_id = 0, frame_id = 0;
	u32 err_group = 0, err_code = 0;

	BPF_CORE_READ_INTO(&graph_id, done, graph_id);
	BPF_CORE_READ_INTO(&node_ctx_id, done, node_ctx_id);
	BPF_CORE_READ_INTO(&frame_id, done, frame_id);
	BPF_CORE_READ_INTO(&err_group, done, header.err.err_group);
	BPF_CORE_READ_INTO(&err_code, done, header.err.err_code);

	if (LINUX_KERNEL_VERSION > KERNEL_VERSION(5, 19, 0))
		bpf_vprintk("graph_ent func=ipu7_psys_handle_task_done args=graph_id=%u;node=%u;frame_id=%u;error=%s",
			    graph_id, node_ctx_id, frame_id,
			    ipu7_psys_evt_error_str[error < N_IPU7_PSYS_EVT_ERROR ? error : 0]);
	else
		bpf_printk("graph_ent func=ipu7_psys_handle_task_done args=graph_id=%u;node=%u;frame_id=%u",
			   graph_id, node_ctx_id, frame_id);

	if (error)
		bpf_vprintk("A|ipu_fw_psys/graph%u;/dev ipu7|TASK_DONE|node=%u;frame_id=%u;err=%s;err_group=%u;err_code=%u|ipu7-trace",
			   graph_id, node_ctx_id, frame_id,
			   ipu7_psys_evt_error_str[error < N_IPU7_PSYS_EVT_ERROR ? error : 0],
			   err_group, err_code);

	BPF_CORE_READ_INTO(&tq, done, header.header.user_token);
	{
		u32 tkey = IPU7_PSYS_TERM_KEY(graph_id, node_ctx_id, frame_id);
		u8 *cnt = bpf_map_lookup_elem(&ipu7_psys_term_count, &tkey);
		bool open = graph_id < IPU7_PSYS_MAX_GRAPHS &&
			    node_ctx_id < IPU7_PSYS_MAX_GRAPH_NODES &&
			    g_psys.inflight[IPU7_PSYS_INFLIGHT_IDX(graph_id, node_ctx_id)] > 0;

		if (cnt) {
			ipu7_psys_output_bufs(false, open, true, tq, graph_id,
					      node_ctx_id, frame_id, *cnt);
			bpf_map_delete_elem(&ipu7_psys_term_count, &tkey);
		}

		if (open) {
			g_psys.inflight[IPU7_PSYS_INFLIGHT_IDX(graph_id, node_ctx_id)]--;
			g_psys.inflight_total--;
			bpf_vprintk("E|ipu_fw_psys/graph%u_node%u;/dev ipu7|TASK|frame_id=%u;err=%s|ipu7-trace",
				   graph_id, node_ctx_id, frame_id,
				   ipu7_psys_evt_error_str[error < N_IPU7_PSYS_EVT_ERROR ? error : 0]);
			bpf_printk("C|ipu_fw_psys;/dev ipu7|psys_tasks_inflight/count|%d|ipu7-trace",
				   g_psys.inflight_total);
		}
	}
	bpf_printk("graph_ret func=ipu7_psys_handle_task_done ret=0");
}

/*
 * FW events (acks) processing, called from the PSYS threaded ISR
 */
SEC("kprobe/ipu7_psys_handle_events")
int BPF_KPROBE(ipu7_psys_handle_events_entry, struct ipu7_psys___local *psys)
{
	int dev_state = 0;

	/* the field is absent from some ipu7 builds; -1 reports it as unknown */
	if (bpf_core_field_exists(psys->dev_state))
		BPF_CORE_READ_INTO(&dev_state, psys, dev_state);
	else
		dev_state = -1;
	bpf_printk("graph_ent func=ipu7_psys_handle_events args=dev_state=%d",
		   dev_state);
	bpf_printk("B|ipu_fw_psys;/dev ipu7|handle_events||ipu7-trace");
	return 0;
}

/*
 * The ack handlers (graph open/close, task done) are static and inlined in
 * ipu7_psys_handle_events(), so they cannot be probed: decode the FW message
 * as soon as ipu7_fw_psys_event_handle() has copied it out of the ack queue.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u64);
	__type(value, u64);
} ipu7_psys_event_buf SEC(".maps");

SEC("kprobe/ipu7_fw_psys_event_handle")
int BPF_KPROBE(ipu7_fw_psys_event_handle_entry,
	       struct ipu7_psys___local *psys, void *buf_ptr)
{
	u64 id = bpf_get_current_pid_tgid();
	u64 buf = (u64)buf_ptr;

	bpf_map_update_elem(&ipu7_psys_event_buf, &id, &buf, BPF_ANY);
	return 0;
}

SEC("kretprobe/ipu7_fw_psys_event_handle")
int BPF_KRETPROBE(ipu7_fw_psys_event_handle_exit, int ret)
{
	u64 id = bpf_get_current_pid_tgid();
	struct ia_gofo_msg_header_ack___local *ack;
	u16 type = 0;
	u32 err_group = 0, err_code = 0, error = 0;
	u64 *buf;

	buf = bpf_map_lookup_elem(&ipu7_psys_event_buf, &id);
	if (!buf)
		return 0;
	ack = (void *)*buf;
	bpf_map_delete_elem(&ipu7_psys_event_buf, &id);
	if (ret)
		return 0;

	BPF_CORE_READ_INTO(&type, ack, header.tlv_header.tlv_type);
	BPF_CORE_READ_INTO(&err_group, ack, err.err_group);
	BPF_CORE_READ_INTO(&err_code, ack, err.err_code);
	type &= IPU7_PSYS_TLV_TYPE_MASK;
	if (err_code)
		error = err_group == IPU7_PSYS_MSG_ERR_GROUP_TASK ?
			IPU7_PSYS_EVT_ERROR_FRAME : IPU7_PSYS_EVT_ERROR_INTERNAL;

	switch (type) {
	case IPU7_PSYS_MSG_TYPE_GRAPH_OPEN_ACK:
		ipu7_psys_graph_open_ack(ack);
		break;
	case IPU7_PSYS_MSG_TYPE_TASK_DONE:
		ipu7_psys_task_done(ack, error);
		break;
	case IPU7_PSYS_MSG_TYPE_GRAPH_CLOSE_ACK:
		ipu7_psys_graph_close_ack(ack);
		break;
	}
	return 0;
}

SEC("kretprobe/ipu7_psys_handle_events")
int BPF_KRETPROBE(ipu7_psys_handle_events_exit)
{
	bpf_printk("E|ipu_fw_psys;/dev ipu7|handle_events||ipu7-trace");
	bpf_printk("graph_ret func=ipu7_psys_handle_events ret=0");
	return 0;
}
