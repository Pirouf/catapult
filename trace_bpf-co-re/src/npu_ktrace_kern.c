/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * Intel NPU (intel_vpu driver, /dev/accel/accel0) inference tracing.
 *
 * The intel_vpu built-in trace events (/sys/kernel/tracing/events/vpu) take
 * precedence and are NOT duplicated here:
 *   vpu:job  create / submit (doorbell) / done of every job
 *   vpu:pm   (runtime) suspend / resume [done]
 *   vpu:jsm  firmware IPC messages [tx] / [rx]
 * The catapult npu_parser builds the job slices, jobs in flight and inference
 * latency from them.
 *
 * This tracer only adds what those events do not provide, with kprobes
 * reported with bpf_trace_printk() in the Catapult (trace-viewer) text format:
 *   graph_ent / graph_ret : ioctl / driver function entry and exit
 *   npu_job_status:       : JOB_DONE status and interrupt -> done callback
 *                           latency (vpu:job "done" has no status)
 *   B / E                 : firmware boot slices
 *   C                     : counters in us
 *   A                     : alerts (ioctl and boot failures)
 *
 * Counters:
 *   npu_submit_ioctl/us     submit ioctl duration (host overhead up to doorbell)
 *   npu_bo_wait/us          user space fence wait
 *   npu_bo_create/us        buffer object allocation
 *   npu_mmu_map/us          NPU MMU page table update of one buffer
 *
 * Built standalone, or included in a composite tracer (see
 * ipu7-isys-npu_ktrace_kern.c) after defining NPU_KTRACE_EMBEDDED.
 */
#ifndef NPU_KTRACE_EMBEDDED
#define BPF_NO_GLOBAL_DATA
#include "vmlinux_local.h"

#include <linux/version.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <bpf/bpf_core_read.h> /* CO-RE */
#include <bpf/bpf_tracing.h> /* BPF_KPROBE */

#ifndef bpf_target_defined
#warning "Tracing need __TARGET_ARCH_xxx defines"
#endif

char _license[] SEC("license") = "GPL";
u32 _version SEC("version") = LINUX_VERSION_CODE;

extern int LINUX_KERNEL_VERSION __kconfig;

/* https://nakryiko.com/posts/bpf-tips-printk/ */
struct trace_event_raw_bpf_trace_printk___x {};

#undef  bpf_printk  // See /usr/include/bpf/bpf_helpers.h
#define bpf_printk(fmt, ...)					\
 ({								\
	static char ____fmt[] = fmt "\0";				\
	if (bpf_core_type_exists( struct trace_event_raw_bpf_trace_printk___x)) { \
		bpf_trace_printk(____fmt, sizeof(____fmt) - 1, ##__VA_ARGS__); \
	} else {							\
		____fmt[sizeof(____fmt) - 2] = '\n';			\
		bpf_trace_printk(____fmt, sizeof(____fmt), ##__VA_ARGS__); \
	}								\
 })

#undef  bpf_vprintk  // See /usr/include/bpf/bpf_helpers.h
#define bpf_vprintk(fmt, args...)				\
({								\
	static const char ___fmt[] = fmt;			\
	unsigned long long ___param[___bpf_narg(args)];		\
								\
	_Pragma("GCC diagnostic push")				\
	_Pragma("GCC diagnostic ignored \"-Wint-conversion\"")	\
	___bpf_fill(___param, args);				\
	_Pragma("GCC diagnostic pop")				\
								\
	bpf_trace_vprintk(___fmt, sizeof(___fmt),		\
			  ___param, sizeof(___param));		\
								\
})
#endif /* NPU_KTRACE_EMBEDDED */

#include "bpf-npu-defs.h"

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, NPU_MAX_THREADS);
	__type(key, u64);
	__type(value, struct npu_tid_entry);
} npu_tid_start SEC(".maps");

enum npu_global_idx {
	NPU_G_IRQ_TS = 0,
	NPU_G_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NPU_G_MAX);
	__type(key, u32);
	__type(value, s64);
} npu_globals SEC(".maps");

static __always_inline void npu_tid_enter(enum npu_tid_kind kind, u64 data)
{
	u64 key = NPU_TID_KEY((u32)bpf_get_current_pid_tgid(), kind);
	struct npu_tid_entry e = { .ts = bpf_ktime_get_ns(), .data = data };

	bpf_map_update_elem(&npu_tid_start, &key, &e, BPF_ANY);
}

/* returns the elapsed time in ns since npu_tid_enter(), 0 if unknown */
static __always_inline u64 npu_tid_exit(enum npu_tid_kind kind, u64 *data)
{
	u64 key = NPU_TID_KEY((u32)bpf_get_current_pid_tgid(), kind);
	struct npu_tid_entry *e = bpf_map_lookup_elem(&npu_tid_start, &key);
	u64 dt = 0;

	if (!e)
		return 0;
	dt = bpf_ktime_get_ns() - e->ts;
	if (data)
		*data = e->data;
	bpf_map_delete_elem(&npu_tid_start, &key);
	return dt;
}

/*
 * Submit ioctls (legacy DRM_IOCTL_IVPU_SUBMIT and the command queue API
 * DRM_IOCTL_IVPU_CMDQ_SUBMIT used by recent Level Zero NPU drivers)
 */
SEC("kprobe/ivpu_submit_ioctl")
int BPF_KPROBE(ivpu_submit_ioctl_entry, void *dev,
	       struct drm_ivpu_submit___local *args)
{
	u32 buffer_count = 0, engine = 0, priority = 0;

	BPF_CORE_READ_INTO(&buffer_count, args, buffer_count);
	BPF_CORE_READ_INTO(&engine, args, engine);
	BPF_CORE_READ_INTO(&priority, args, priority);
	npu_tid_enter(NPU_TID_SUBMIT, 0);
	bpf_printk("graph_ent func=ivpu_submit_ioctl args=buffer_count=%u;engine=%u;priority=%u",
		   buffer_count, engine, priority);
	return 0;
}

SEC("kretprobe/ivpu_submit_ioctl")
int BPF_KRETPROBE(ivpu_submit_ioctl_exit, int ret)
{
	u64 dt = npu_tid_exit(NPU_TID_SUBMIT, NULL);

	bpf_printk("graph_ret func=ivpu_submit_ioctl ret=%d", ret);
	if (dt)
		bpf_printk("C|" NPU_TRACK "|npu_submit_ioctl/us|%llu|" NPU_TRACE_TAG,
			   dt / 1000);
	if (ret)
		bpf_printk("A|%u|NPU_SUBMIT_FAILED|ret=%d|" NPU_TRACE_TAG,
			   (u32)(bpf_get_current_pid_tgid() >> 32), ret);
	return 0;
}

SEC("kprobe/ivpu_cmdq_submit_ioctl")
int BPF_KPROBE(ivpu_cmdq_submit_ioctl_entry, void *dev,
	       struct drm_ivpu_cmdq_submit___local *args)
{
	u32 buffer_count = 0, cmdq_id = 0;

	BPF_CORE_READ_INTO(&buffer_count, args, buffer_count);
	BPF_CORE_READ_INTO(&cmdq_id, args, cmdq_id);
	npu_tid_enter(NPU_TID_SUBMIT, 0);
	bpf_printk("graph_ent func=ivpu_cmdq_submit_ioctl args=buffer_count=%u;cmdq_id=%u",
		   buffer_count, cmdq_id);
	return 0;
}

SEC("kretprobe/ivpu_cmdq_submit_ioctl")
int BPF_KRETPROBE(ivpu_cmdq_submit_ioctl_exit, int ret)
{
	u64 dt = npu_tid_exit(NPU_TID_SUBMIT, NULL);

	bpf_printk("graph_ret func=ivpu_cmdq_submit_ioctl ret=%d", ret);
	if (dt)
		bpf_printk("C|" NPU_TRACK "|npu_submit_ioctl/us|%llu|" NPU_TRACE_TAG,
			   dt / 1000);
	if (ret)
		bpf_printk("A|%u|NPU_SUBMIT_FAILED|ret=%d|" NPU_TRACE_TAG,
			   (u32)(bpf_get_current_pid_tgid() >> 32), ret);
	return 0;
}

/*
 * JOB_DONE IPC: hard irq, then the IPC irq work runs the job done consumer
 * callback. On PREEMPT_RT the irq work runs in a thread, so this latency
 * directly delays the inference result.
 */
SEC("kprobe/ivpu_ipc_irq_handler")
int BPF_KPROBE(ivpu_ipc_irq_handler_entry, void *vdev)
{
	u32 idx = NPU_G_IRQ_TS;
	s64 now = (s64)bpf_ktime_get_ns();

	bpf_map_update_elem(&npu_globals, &idx, &now, BPF_ANY);
	return 0;
}

/*
 * "npu_job_status:" record, before the vpu:job "done" event of the same job:
 * firmware job status and the JOB_DONE interrupt -> callback latency.
 */
SEC("kprobe/ivpu_job_done_callback")
int BPF_KPROBE(ivpu_job_done_callback_entry, void *vdev, void *ipc_hdr,
	       struct vpu_jsm_msg___local *jsm_msg)
{
	u32 idx = NPU_G_IRQ_TS;
	u32 job_id = 0, job_status = 0, engine = 0, result = 0;
	u64 irq_us = 0;
	s64 *irq_ts;

	if (!jsm_msg)
		return 0;
	BPF_CORE_READ_INTO(&result, jsm_msg, result);
	BPF_CORE_READ_INTO(&job_id, jsm_msg, payload.job_done.job_id);
	BPF_CORE_READ_INTO(&job_status, jsm_msg, payload.job_done.job_status);
	BPF_CORE_READ_INTO(&engine, jsm_msg, payload.job_done.engine_idx);

	irq_ts = bpf_map_lookup_elem(&npu_globals, &idx);
	if (irq_ts && *irq_ts)
		irq_us = (bpf_ktime_get_ns() - (u64)*irq_ts) / 1000;

	bpf_vprintk("npu_job_status: job_id=%u status=0x%x engine=%u result=0x%x irq_to_done_us=%llu",
		    job_id, job_status, engine, result, irq_us);
	return 0;
}

/*
 * User space fence wait (DRM_IOCTL_IVPU_BO_WAIT): the inference result is
 * consumed when it returns.
 */
SEC("kprobe/ivpu_bo_wait_ioctl")
int BPF_KPROBE(ivpu_bo_wait_ioctl_entry, void *dev,
	       struct drm_ivpu_bo_wait___local *args)
{
	u32 handle = 0;
	s64 timeout_ns = 0;

	BPF_CORE_READ_INTO(&handle, args, handle);
	BPF_CORE_READ_INTO(&timeout_ns, args, timeout_ns);
	npu_tid_enter(NPU_TID_BO_WAIT, (u64)args);
	bpf_printk("graph_ent func=ivpu_bo_wait_ioctl args=handle=%u;timeout_ns=%lld",
		   handle, timeout_ns);
	return 0;
}

SEC("kretprobe/ivpu_bo_wait_ioctl")
int BPF_KRETPROBE(ivpu_bo_wait_ioctl_exit, int ret)
{
	u64 data = 0;
	u64 dt = npu_tid_exit(NPU_TID_BO_WAIT, &data);

	bpf_printk("graph_ret func=ivpu_bo_wait_ioctl ret=%d", ret);
	if (dt)
		bpf_printk("C|" NPU_TRACK "|npu_bo_wait/us|%llu|" NPU_TRACE_TAG,
			   dt / 1000);
	if (ret)
		bpf_printk("A|%u|NPU_BO_WAIT_FAILED|ret=%d|" NPU_TRACE_TAG,
			   (u32)(bpf_get_current_pid_tgid() >> 32), ret);
	return 0;
}

/*
 * Buffer object allocation (DRM_IOCTL_IVPU_BO_CREATE)
 */
SEC("kprobe/ivpu_bo_create_ioctl")
int BPF_KPROBE(ivpu_bo_create_ioctl_entry, void *dev,
	       struct drm_ivpu_bo_create___local *args)
{
	u64 size = 0;
	u32 flags = 0;

	BPF_CORE_READ_INTO(&size, args, size);
	BPF_CORE_READ_INTO(&flags, args, flags);
	npu_tid_enter(NPU_TID_BO_CREATE, (u64)args);
	bpf_printk("graph_ent func=ivpu_bo_create_ioctl args=size=%llu;flags=0x%x",
		   size, flags);
	return 0;
}

SEC("kretprobe/ivpu_bo_create_ioctl")
int BPF_KRETPROBE(ivpu_bo_create_ioctl_exit, int ret)
{
	struct drm_ivpu_bo_create___local *args;
	u64 data = 0, vpu_addr = 0;
	u32 handle = 0;
	u64 dt = npu_tid_exit(NPU_TID_BO_CREATE, &data);

	args = (struct drm_ivpu_bo_create___local *)data;
	if (args) {
		BPF_CORE_READ_INTO(&handle, args, handle);
		BPF_CORE_READ_INTO(&vpu_addr, args, vpu_addr);
	}
	bpf_printk("graph_ret func=ivpu_bo_create_ioctl ret=%d;handle=%u;vpu_addr=0x%llx",
		   ret, handle, vpu_addr);
	if (dt)
		bpf_printk("C|" NPU_TRACK "|npu_bo_create/us|%llu|" NPU_TRACE_TAG,
			   dt / 1000);
	if (ret)
		bpf_printk("A|%u|NPU_BO_CREATE_FAILED|ret=%d|" NPU_TRACE_TAG,
			   (u32)(bpf_get_current_pid_tgid() >> 32), ret);
	return 0;
}

/*
 * NPU MMU page table update of one buffer object. ivpu_mmu_context_map_page()
 * is called per 4K/64K page (thousands of calls), so it is aggregated here.
 */
SEC("kprobe/ivpu_mmu_context_map_sgt")
int BPF_KPROBE(ivpu_mmu_context_map_sgt_entry, void *vdev,
	       struct ivpu_mmu_context___local *mmu_ctx, u64 vpu_addr)
{
	u32 ctx_id = 0;

	BPF_CORE_READ_INTO(&ctx_id, mmu_ctx, id);
	npu_tid_enter(NPU_TID_MMU_MAP, vpu_addr);
	bpf_printk("graph_ent func=ivpu_mmu_context_map_sgt args=ctx=%u;vpu_addr=0x%llx",
		   ctx_id, vpu_addr);
	return 0;
}

SEC("kretprobe/ivpu_mmu_context_map_sgt")
int BPF_KRETPROBE(ivpu_mmu_context_map_sgt_exit, int ret)
{
	u64 dt = npu_tid_exit(NPU_TID_MMU_MAP, NULL);

	bpf_printk("graph_ret func=ivpu_mmu_context_map_sgt ret=%d", ret);
	if (dt)
		bpf_printk("C|" NPU_TRACK "|npu_mmu_map/us|%llu|" NPU_TRACE_TAG,
			   dt / 1000);
	return 0;
}

/*
 * Firmware boot (cold boot or resume from D0i3), nested in the vpu:pm resume
 * events: the first job after an idle period pays this latency.
 */
SEC("kprobe/ivpu_boot")
int BPF_KPROBE(ivpu_boot_entry)
{
	bpf_printk("graph_ent func=ivpu_boot args=");
	bpf_printk("B|" NPU_TRACK "|FW_BOOT||" NPU_TRACE_TAG);
	return 0;
}

SEC("kretprobe/ivpu_boot")
int BPF_KRETPROBE(ivpu_boot_exit, int ret)
{
	bpf_printk("E|" NPU_TRACK "|FW_BOOT|ret=%d|" NPU_TRACE_TAG, ret);
	bpf_printk("graph_ret func=ivpu_boot ret=%d", ret);
	if (ret)
		bpf_printk("A|%u|NPU_BOOT_FAILED|ret=%d|" NPU_TRACE_TAG,
			   (u32)(bpf_get_current_pid_tgid() >> 32), ret);
	return 0;
}
