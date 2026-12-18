/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef BPF_IPU7_PSYS_DEFS_H
#define BPF_IPU7_PSYS_DEFS_H

/*
 * IPU7 PSYS BTF info (ipu7-drivers/drivers/media/pci/intel/ipu7/psys).
 *
 * Only the members read by ipu7-isys-psys_ktrace_kern.c are declared: CO-RE
 * relocates every access by member name, so these local layouts do not need
 * to match the kernel ones.
 */

#define IPU7_PSYS_MAX_GRAPHS		8
#define IPU7_PSYS_MAX_GRAPH_NODES	5
/* flat per graph/node table, power of two so the verifier can bound the index */
#define IPU7_PSYS_MAX_TERMS		32
#define IPU7_PSYS_TLV_TYPE_MASK		0x3f
#define IPU7_PSYS_MSG_TYPE_GRAPH_OPEN_ACK	7
#define IPU7_PSYS_MSG_TYPE_TASK_DONE		9
#define IPU7_PSYS_MSG_TYPE_GRAPH_CLOSE_ACK	11
#define IPU7_PSYS_MSG_ERR_GROUP_TASK		4
#define IPU7_PSYS_NODE_SLOTS		8
#define IPU7_PSYS_INFLIGHT_SLOTS	(IPU7_PSYS_MAX_GRAPHS * IPU7_PSYS_NODE_SLOTS)
#define IPU7_PSYS_INFLIGHT_IDX(g, n) \
	((((g) & (IPU7_PSYS_MAX_GRAPHS - 1)) * IPU7_PSYS_NODE_SLOTS) + \
	 ((n) & (IPU7_PSYS_NODE_SLOTS - 1)))

enum ipu7_psys_msg_graph_state {
	IPU7_PSYS_GRAPH_STATE_CLOSED = 0,
	IPU7_PSYS_GRAPH_STATE_OPEN_WAIT,
	IPU7_PSYS_GRAPH_STATE_OPEN,
	IPU7_PSYS_GRAPH_STATE_CLOSE_WAIT,
	N_IPU7_PSYS_GRAPH_STATE
};

static const char ipu7_psys_graph_state_str[N_IPU7_PSYS_GRAPH_STATE][24] = {
	"GRAPH_CLOSED",
	"GRAPH_OPEN_WAIT",
	"GRAPH_OPEN",
	"GRAPH_CLOSE_WAIT",
};

enum ipu7_psys_event_error_type {
	IPU7_PSYS_EVT_ERROR_NONE = 0,
	IPU7_PSYS_EVT_ERROR_INTERNAL,
	IPU7_PSYS_EVT_ERROR_FRAME,
	IPU7_PSYS_EVT_ERROR_FORCE_CLOSED,
	N_IPU7_PSYS_EVT_ERROR
};

static const char ipu7_psys_evt_error_str[N_IPU7_PSYS_EVT_ERROR][20] = {
	"None",
	"ERROR_INTERNAL",
	"ERROR_FRAME",
	"ERROR_FORCE_CLOSED",
};

struct ipu7_psys_state {
	/* graph state seen by the tracer, one FSM track per graph_id */
	u8 graph_state[IPU7_PSYS_MAX_GRAPHS];
	bool graph_first[IPU7_PSYS_MAX_GRAPHS];
	/* task requests sent to the FW and not yet done, per graph/node */
	int inflight[IPU7_PSYS_INFLIGHT_SLOTS];
	int inflight_total;
	bool dev_first;
};

struct ipu7_psys___local {
	int ready; /* psys fw status */
	int dev_state;
} __attribute__((preserve_access_index));

struct ipu7_psys_stream___local {
	u8 graph_id;
	u8 num_nodes;
	int graph_state;
} __attribute__((preserve_access_index));

/* Packed layout must match the uapi (36 bytes) so array strides are right. */
struct ipu7_psys_uapi_buffer {
	u64 len;
	union {
		s32 fd;
		void *userptr;
		u64 reserved;
	} base;
	u32 data_offset;
	u32 bytes_used;
	u32 flags;
	u32 reserved[2];
} __attribute__((packed));

struct ipu_psys_term_buffers___local {
	u8 term_id;
	struct ipu7_psys_uapi_buffer term_buf;
} __attribute__((packed, preserve_access_index));

struct ipu_psys_task_queue___local {
	struct ipu_psys_term_buffers___local task_buffers[IPU7_PSYS_MAX_TERMS];
	int task_state;
} __attribute__((preserve_access_index));

struct ipu_psys_graph_info___local {
	u8 graph_id;
	u8 num_nodes;
} __attribute__((preserve_access_index));

struct ipu_psys_task_request___local {
	u8 graph_id;
	u8 node_ctx_id;
	u8 frame_id;
	u8 term_buf_count;
} __attribute__((preserve_access_index));

struct ia_gofo_tlv_header___local {
	u16 tlv_type;
	u16 tlv_len32;
} __attribute__((preserve_access_index));

struct ia_gofo_msg_header___local {
	struct ia_gofo_tlv_header___local tlv_header;
	u64 user_token;
} __attribute__((preserve_access_index));

struct ia_gofo_msg_header_ack___local {
	struct ia_gofo_msg_header___local header;
	struct ia_gofo_msg_err___local err;
} __attribute__((preserve_access_index));

struct ipu7_msg_task_done___local {
	struct ia_gofo_msg_header_ack___local header;
	u8 graph_id;
	u8 frame_id;
	u8 node_ctx_id;
	u8 profile_idx;
	u8 frag_id;
} __attribute__((preserve_access_index));

struct ipu7_msg_graph_open_ack___local {
	struct ia_gofo_msg_header_ack___local header;
	u8 graph_id;
} __attribute__((preserve_access_index));

struct ipu7_msg_graph_close_ack___local {
	struct ia_gofo_msg_header_ack___local header;
	u8 graph_id;
} __attribute__((preserve_access_index));

#endif /* BPF_IPU7_PSYS_DEFS_H */
