/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef BPF_NPU_DEFS_H
#define BPF_NPU_DEFS_H

/*
 * Intel NPU (intel_vpu / drivers/accel/ivpu) BTF info.
 *
 * Only the members read by npu_ktrace_kern.c are declared: CO-RE relocates
 * every access by member name against the intel_vpu module BTF, so these
 * local layouts do not need to match the kernel ones.
 */

#define NPU_TRACE_TAG		"npu-trace"
#define NPU_TRACK		"ivpu;/dev accel0"

#define NPU_MAX_THREADS		1024

/* per-thread entry timestamps, keyed by NPU_TID_KEY(tid, kind) */
enum npu_tid_kind {
	NPU_TID_SUBMIT = 0,
	NPU_TID_BO_CREATE,
	NPU_TID_BO_WAIT,
	NPU_TID_MMU_MAP,
};
#define NPU_TID_KEY(tid, kind)	(((u64)(tid) << 8) | (kind))

struct npu_tid_entry {
	u64 ts;
	u64 data;	/* ioctl argument pointer */
};

struct ivpu_mmu_context___local {
	u32 id;
} __attribute__((preserve_access_index));

struct vpu_ipc_msg_payload_job_done___local {
	u32 engine_idx;
	u32 db_idx;
	u32 job_id;
	u32 job_status;
} __attribute__((preserve_access_index));

union vpu_ipc_msg_payload___local {
	struct vpu_ipc_msg_payload_job_done___local job_done;
} __attribute__((preserve_access_index));

struct vpu_jsm_msg___local {
	u32 type;
	u32 status;
	u32 request_id;
	u32 result;
	union vpu_ipc_msg_payload___local payload;
} __attribute__((preserve_access_index));

struct drm_ivpu_submit___local {
	u32 buffer_count;
	u32 engine;
	u32 priority;
} __attribute__((preserve_access_index));

struct drm_ivpu_cmdq_submit___local {
	u32 buffer_count;
	u32 cmdq_id;
} __attribute__((preserve_access_index));

struct drm_ivpu_bo_create___local {
	u64 size;
	u32 flags;
	u32 handle;
	u64 vpu_addr;
} __attribute__((preserve_access_index));

struct drm_ivpu_bo_wait___local {
	u32 handle;
	s64 timeout_ns;
	u32 job_status;
} __attribute__((preserve_access_index));

#endif /* BPF_NPU_DEFS_H */
