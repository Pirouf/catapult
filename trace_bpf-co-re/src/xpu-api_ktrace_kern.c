/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * Level Zero (GPU and NPU) and OpenCL runtime API tracing of any process.
 *
 * uprobes / uretprobes on the system wide loader libraries every Level Zero
 * and OpenCL application goes through:
 *   libze_loader.so.1   oneAPI Level Zero loader (GPU libze-intel-gpu1 and
 *                       NPU intel-level-zero-npu drivers, OpenVINO NPU plugin)
 *   libOpenCL.so.1      OpenCL ICD loader (intel-opencl-icd, OpenVINO GPU plugin)
 * The probes are attached to the library inode, so already running and newly
 * started processes are traced without restart or LD_PRELOAD, only while the
 * tracer is loaded.
 *
 * Reported with bpf_trace_printk() in the Catapult (trace-viewer) text format
 * on the calling thread:
 *   graph_ent / graph_ret : API call slices with arguments (kfunc_parser), so
 *                           driver ioctl kprobes of composite tracers (e.g.
 *                           npu-xpu-api) nest under the API call
 *   A                     : alerts on API calls returning an error
 *
 * Device side activity comes from the kernel trace events (i915, xe, vpu,
 * dma_fence). Graph extension calls (zeGraph*) are resolved by the NPU driver
 * through zeDriverGetExtensionFunctionAddress() and not exported, only their
 * zeCommandQueueExecuteCommandLists / zeFenceHostSynchronize are seen.
 *
 * Built standalone, or included in a composite tracer (see
 * npu-xpu-api_ktrace_kern.c) after defining XPU_API_EMBEDDED.
 */
#ifndef XPU_API_EMBEDDED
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
#endif /* XPU_API_EMBEDDED */

#ifndef XPU_ZE_LIB
#define XPU_ZE_LIB	"/usr/lib/x86_64-linux-gnu/libze_loader.so.1"
#endif
#ifndef XPU_CL_LIB
#define XPU_CL_LIB	"/usr/lib/x86_64-linux-gnu/libOpenCL.so.1"
#endif
#define XPU_TRACE_TAG	"xpu-api"
#define XPU_NAME_LEN	64

#define XPU_PID()	((u32)(bpf_get_current_pid_tgid() >> 32))

/* ze_result_t return: ZE_RESULT_SUCCESS == 0 */
#define XPU_ZE_RETPROBE(fn)						\
SEC("uretprobe/" XPU_ZE_LIB ":" #fn)					\
int BPF_KRETPROBE(fn##_exit, u32 ret)					\
{									\
	bpf_printk("graph_ret func=" #fn " ret=0x%x", ret);		\
	if (ret)							\
		bpf_printk("A|%u|ZE_API_ERROR|func=" #fn ";ret=0x%x|"	\
			   XPU_TRACE_TAG, XPU_PID(), ret);		\
	return 0;							\
}

/* cl_int return: CL_SUCCESS == 0 */
#define XPU_CL_RETPROBE(fn)						\
SEC("uretprobe/" XPU_CL_LIB ":" #fn)					\
int BPF_KRETPROBE(fn##_exit, int ret)					\
{									\
	bpf_printk("graph_ret func=" #fn " ret=%d", ret);		\
	if (ret)							\
		bpf_printk("A|%u|CL_API_ERROR|func=" #fn ";ret=%d|"	\
			   XPU_TRACE_TAG, XPU_PID(), ret);		\
	return 0;							\
}

/* OpenCL object creation: returns the object, errors go to errcode_ret */
#define XPU_CL_OBJ_RETPROBE(fn)						\
SEC("uretprobe/" XPU_CL_LIB ":" #fn)					\
int BPF_KRETPROBE(fn##_exit, void *ret)					\
{									\
	bpf_printk("graph_ret func=" #fn " ret=0x%llx", ret);		\
	if (!ret)							\
		bpf_printk("A|%u|CL_API_ERROR|func=" #fn ";ret=NULL|"	\
			   XPU_TRACE_TAG, XPU_PID());			\
	return 0;							\
}

#define XPU_ZE_PROBE0(fn)						\
SEC("uprobe/" XPU_ZE_LIB ":" #fn)					\
int BPF_KPROBE(fn##_entry)						\
{									\
	bpf_printk("graph_ent func=" #fn);				\
	return 0;							\
}									\
XPU_ZE_RETPROBE(fn)

#define XPU_CL_PROBE0(fn)						\
SEC("uprobe/" XPU_CL_LIB ":" #fn)					\
int BPF_KPROBE(fn##_entry)						\
{									\
	bpf_printk("graph_ent func=" #fn);				\
	return 0;							\
}									\
XPU_CL_RETPROBE(fn)

/* first argument is a handle (queue, command list, fence, event, ...) */
#define XPU_ZE_PROBE_H(fn, hname)					\
SEC("uprobe/" XPU_ZE_LIB ":" #fn)					\
int BPF_KPROBE(fn##_entry, void *h)					\
{									\
	bpf_printk("graph_ent func=" #fn " args=" hname "=0x%llx", h);	\
	return 0;							\
}									\
XPU_ZE_RETPROBE(fn)

#define XPU_ZE_PROBE_SYNC(fn, hname)					\
SEC("uprobe/" XPU_ZE_LIB ":" #fn)					\
int BPF_KPROBE(fn##_entry, void *h, u64 timeout)			\
{									\
	bpf_printk("graph_ent func=" #fn " args=" hname "=0x%llx;timeout=%llu", \
		   h, timeout);						\
	return 0;							\
}									\
XPU_ZE_RETPROBE(fn)

#define XPU_CL_PROBE_H(fn, hname)					\
SEC("uprobe/" XPU_CL_LIB ":" #fn)					\
int BPF_KPROBE(fn##_entry, void *h)					\
{									\
	bpf_printk("graph_ent func=" #fn " args=" hname "=0x%llx", h);	\
	return 0;							\
}									\
XPU_CL_RETPROBE(fn)

/*
 * Level Zero (ze_api.h)
 */
SEC("uprobe/" XPU_ZE_LIB ":zeInit")
int BPF_KPROBE(zeInit_entry, u32 flags)
{
	bpf_printk("graph_ent func=zeInit args=flags=0x%x", flags);
	return 0;
}
XPU_ZE_RETPROBE(zeInit)

XPU_ZE_PROBE0(zeContextCreate)

/* ze_command_queue_desc_t: stype, pNext, ordinal, index, flags, mode, priority */
struct xpu_ze_command_queue_desc {
	u32 stype;
	const void *pNext;
	u32 ordinal;
	u32 index;
	u32 flags;
	u32 mode;
	u32 priority;
};

SEC("uprobe/" XPU_ZE_LIB ":zeCommandQueueCreate")
int BPF_KPROBE(zeCommandQueueCreate_entry, void *hContext, void *hDevice,
	       const struct xpu_ze_command_queue_desc *desc)
{
	struct xpu_ze_command_queue_desc d = {};

	bpf_probe_read_user(&d, sizeof(d), desc);
	bpf_printk("graph_ent func=zeCommandQueueCreate args=ordinal=%u;index=%u;mode=%u",
		   d.ordinal, d.index, d.mode);
	return 0;
}
XPU_ZE_RETPROBE(zeCommandQueueCreate)

XPU_ZE_PROBE0(zeCommandListCreate)

SEC("uprobe/" XPU_ZE_LIB ":zeCommandListCreateImmediate")
int BPF_KPROBE(zeCommandListCreateImmediate_entry, void *hContext, void *hDevice,
	       const struct xpu_ze_command_queue_desc *altdesc)
{
	struct xpu_ze_command_queue_desc d = {};

	bpf_probe_read_user(&d, sizeof(d), altdesc);
	bpf_printk("graph_ent func=zeCommandListCreateImmediate args=ordinal=%u;index=%u;mode=%u",
		   d.ordinal, d.index, d.mode);
	return 0;
}
XPU_ZE_RETPROBE(zeCommandListCreateImmediate)

XPU_ZE_PROBE_H(zeCommandListClose, "cmdlist")
XPU_ZE_PROBE_H(zeCommandListReset, "cmdlist")

/* ze_group_count_t */
struct xpu_ze_group_count {
	u32 groupCountX;
	u32 groupCountY;
	u32 groupCountZ;
};

SEC("uprobe/" XPU_ZE_LIB ":zeCommandListAppendLaunchKernel")
int BPF_KPROBE(zeCommandListAppendLaunchKernel_entry, void *hCommandList,
	       void *hKernel, const struct xpu_ze_group_count *pLaunchFuncArgs,
	       void *hSignalEvent, u32 numWaitEvents)
{
	struct xpu_ze_group_count g = {};

	bpf_probe_read_user(&g, sizeof(g), pLaunchFuncArgs);
	bpf_vprintk("graph_ent func=zeCommandListAppendLaunchKernel args=cmdlist=0x%llx;kernel=0x%llx;groups=%ux%ux%u;wait=%u",
		    hCommandList, hKernel, g.groupCountX, g.groupCountY,
		    g.groupCountZ, numWaitEvents);
	return 0;
}
XPU_ZE_RETPROBE(zeCommandListAppendLaunchKernel)

SEC("uprobe/" XPU_ZE_LIB ":zeCommandListAppendMemoryCopy")
int BPF_KPROBE(zeCommandListAppendMemoryCopy_entry, void *hCommandList,
	       void *dstptr, const void *srcptr, u64 size)
{
	bpf_printk("graph_ent func=zeCommandListAppendMemoryCopy args=cmdlist=0x%llx;size=%llu",
		   hCommandList, size);
	return 0;
}
XPU_ZE_RETPROBE(zeCommandListAppendMemoryCopy)

SEC("uprobe/" XPU_ZE_LIB ":zeCommandListAppendBarrier")
int BPF_KPROBE(zeCommandListAppendBarrier_entry, void *hCommandList,
	       void *hSignalEvent, u32 numWaitEvents)
{
	bpf_printk("graph_ent func=zeCommandListAppendBarrier args=cmdlist=0x%llx;wait=%u",
		   hCommandList, numWaitEvents);
	return 0;
}
XPU_ZE_RETPROBE(zeCommandListAppendBarrier)

SEC("uprobe/" XPU_ZE_LIB ":zeCommandQueueExecuteCommandLists")
int BPF_KPROBE(zeCommandQueueExecuteCommandLists_entry, void *hCommandQueue,
	       u32 numCommandLists, void **phCommandLists, void *hFence)
{
	bpf_printk("graph_ent func=zeCommandQueueExecuteCommandLists args=queue=0x%llx;lists=%u;fence=0x%llx",
		   hCommandQueue, numCommandLists, hFence);
	return 0;
}
XPU_ZE_RETPROBE(zeCommandQueueExecuteCommandLists)

XPU_ZE_PROBE_SYNC(zeCommandQueueSynchronize, "queue")
XPU_ZE_PROBE_SYNC(zeCommandListHostSynchronize, "cmdlist")
XPU_ZE_PROBE_SYNC(zeFenceHostSynchronize, "fence")
XPU_ZE_PROBE_SYNC(zeEventHostSynchronize, "event")

SEC("uprobe/" XPU_ZE_LIB ":zeMemAllocDevice")
int BPF_KPROBE(zeMemAllocDevice_entry, void *hContext, const void *desc, u64 size)
{
	bpf_printk("graph_ent func=zeMemAllocDevice args=size=%llu", size);
	return 0;
}
XPU_ZE_RETPROBE(zeMemAllocDevice)

SEC("uprobe/" XPU_ZE_LIB ":zeMemAllocHost")
int BPF_KPROBE(zeMemAllocHost_entry, void *hContext, const void *desc, u64 size)
{
	bpf_printk("graph_ent func=zeMemAllocHost args=size=%llu", size);
	return 0;
}
XPU_ZE_RETPROBE(zeMemAllocHost)

SEC("uprobe/" XPU_ZE_LIB ":zeMemAllocShared")
int BPF_KPROBE(zeMemAllocShared_entry, void *hContext, const void *device_desc,
	       const void *host_desc, u64 size)
{
	bpf_printk("graph_ent func=zeMemAllocShared args=size=%llu", size);
	return 0;
}
XPU_ZE_RETPROBE(zeMemAllocShared)

SEC("uprobe/" XPU_ZE_LIB ":zeMemFree")
int BPF_KPROBE(zeMemFree_entry, void *hContext, void *ptr)
{
	bpf_printk("graph_ent func=zeMemFree args=ptr=0x%llx", ptr);
	return 0;
}
XPU_ZE_RETPROBE(zeMemFree)

/* ze_module_desc_t: stype, pNext, format, inputSize, pInputModule, ... */
struct xpu_ze_module_desc {
	u32 stype;
	const void *pNext;
	u32 format;
	u64 inputSize;
};

SEC("uprobe/" XPU_ZE_LIB ":zeModuleCreate")
int BPF_KPROBE(zeModuleCreate_entry, void *hContext, void *hDevice,
	       const struct xpu_ze_module_desc *desc)
{
	struct xpu_ze_module_desc d = {};

	bpf_probe_read_user(&d, sizeof(d), desc);
	bpf_printk("graph_ent func=zeModuleCreate args=format=%u;size=%llu",
		   d.format, d.inputSize);
	return 0;
}
XPU_ZE_RETPROBE(zeModuleCreate)

/* ze_kernel_desc_t: stype, pNext, flags, pKernelName */
struct xpu_ze_kernel_desc {
	u32 stype;
	const void *pNext;
	u32 flags;
	const char *pKernelName;
};

SEC("uprobe/" XPU_ZE_LIB ":zeKernelCreate")
int BPF_KPROBE(zeKernelCreate_entry, void *hModule,
	       const struct xpu_ze_kernel_desc *desc)
{
	struct xpu_ze_kernel_desc d = {};
	char name[XPU_NAME_LEN] = {};

	bpf_probe_read_user(&d, sizeof(d), desc);
	bpf_probe_read_user_str(name, sizeof(name), d.pKernelName);
	bpf_printk("graph_ent func=zeKernelCreate args=name=%s", name);
	return 0;
}
XPU_ZE_RETPROBE(zeKernelCreate)

/*
 * OpenCL (CL/cl.h)
 */
SEC("uprobe/" XPU_CL_LIB ":clCreateContext")
int BPF_KPROBE(clCreateContext_entry, const void *properties, u32 num_devices)
{
	bpf_printk("graph_ent func=clCreateContext args=devices=%u", num_devices);
	return 0;
}
XPU_CL_OBJ_RETPROBE(clCreateContext)

SEC("uprobe/" XPU_CL_LIB ":clCreateCommandQueueWithProperties")
int BPF_KPROBE(clCreateCommandQueueWithProperties_entry, void *context, void *device)
{
	bpf_printk("graph_ent func=clCreateCommandQueueWithProperties args=device=0x%llx",
		   device);
	return 0;
}
XPU_CL_OBJ_RETPROBE(clCreateCommandQueueWithProperties)

SEC("uprobe/" XPU_CL_LIB ":clCreateBuffer")
int BPF_KPROBE(clCreateBuffer_entry, void *context, u64 flags, u64 size)
{
	bpf_printk("graph_ent func=clCreateBuffer args=flags=0x%llx;size=%llu",
		   flags, size);
	return 0;
}
XPU_CL_OBJ_RETPROBE(clCreateBuffer)

XPU_CL_PROBE_H(clReleaseMemObject, "mem")

SEC("uprobe/" XPU_CL_LIB ":clBuildProgram")
int BPF_KPROBE(clBuildProgram_entry, void *program, u32 num_devices,
	       const void *device_list, const char *options)
{
	char opts[XPU_NAME_LEN] = {};

	if (options)
		bpf_probe_read_user_str(opts, sizeof(opts), options);
	bpf_printk("graph_ent func=clBuildProgram args=program=0x%llx;options=%s",
		   program, opts);
	return 0;
}
XPU_CL_RETPROBE(clBuildProgram)

SEC("uprobe/" XPU_CL_LIB ":clCreateKernel")
int BPF_KPROBE(clCreateKernel_entry, void *program, const char *kernel_name)
{
	char name[XPU_NAME_LEN] = {};

	bpf_probe_read_user_str(name, sizeof(name), kernel_name);
	bpf_printk("graph_ent func=clCreateKernel args=name=%s", name);
	return 0;
}
XPU_CL_OBJ_RETPROBE(clCreateKernel)

SEC("uprobe/" XPU_CL_LIB ":clEnqueueNDRangeKernel")
int BPF_KPROBE(clEnqueueNDRangeKernel_entry, void *queue, void *kernel,
	       u32 work_dim, const u64 *global_work_offset,
	       const u64 *global_work_size, const u64 *local_work_size)
{
	u64 g[3] = { 1, 1, 1 }, l[3] = { 0, 0, 0 };
	u32 n = work_dim > 3 ? 3 : work_dim;

	if (n && global_work_size)
		bpf_probe_read_user(g, n * sizeof(u64), global_work_size);
	if (n && local_work_size)
		bpf_probe_read_user(l, n * sizeof(u64), local_work_size);
	bpf_vprintk("graph_ent func=clEnqueueNDRangeKernel args=queue=0x%llx;kernel=0x%llx;global=%llux%llux%llu;local=%llux%llux%llu",
		    queue, kernel, g[0], g[1], g[2], l[0], l[1], l[2]);
	return 0;
}
XPU_CL_RETPROBE(clEnqueueNDRangeKernel)

SEC("uprobe/" XPU_CL_LIB ":clEnqueueReadBuffer")
int BPF_KPROBE(clEnqueueReadBuffer_entry, void *queue, void *buffer,
	       u32 blocking, u64 offset, u64 size)
{
	bpf_printk("graph_ent func=clEnqueueReadBuffer args=queue=0x%llx;blocking=%u;size=%llu",
		   queue, blocking, size);
	return 0;
}
XPU_CL_RETPROBE(clEnqueueReadBuffer)

SEC("uprobe/" XPU_CL_LIB ":clEnqueueWriteBuffer")
int BPF_KPROBE(clEnqueueWriteBuffer_entry, void *queue, void *buffer,
	       u32 blocking, u64 offset, u64 size)
{
	bpf_printk("graph_ent func=clEnqueueWriteBuffer args=queue=0x%llx;blocking=%u;size=%llu",
		   queue, blocking, size);
	return 0;
}
XPU_CL_RETPROBE(clEnqueueWriteBuffer)

SEC("uprobe/" XPU_CL_LIB ":clEnqueueCopyBuffer")
int BPF_KPROBE(clEnqueueCopyBuffer_entry, void *queue, void *src, void *dst,
	       u64 src_offset, u64 dst_offset)
{
	u64 size = PT_REGS_PARM6(ctx);

	bpf_printk("graph_ent func=clEnqueueCopyBuffer args=queue=0x%llx;size=%llu",
		   queue, size);
	return 0;
}
XPU_CL_RETPROBE(clEnqueueCopyBuffer)

SEC("uprobe/" XPU_CL_LIB ":clEnqueueMapBuffer")
int BPF_KPROBE(clEnqueueMapBuffer_entry, void *queue, void *buffer,
	       u32 blocking, u64 map_flags, u64 offset)
{
	u64 size = PT_REGS_PARM6(ctx);

	bpf_printk("graph_ent func=clEnqueueMapBuffer args=queue=0x%llx;blocking=%u;size=%llu",
		   queue, blocking, size);
	return 0;
}
XPU_CL_OBJ_RETPROBE(clEnqueueMapBuffer)

XPU_CL_PROBE_H(clEnqueueUnmapMemObject, "queue")
XPU_CL_PROBE_H(clFlush, "queue")
XPU_CL_PROBE_H(clFinish, "queue")

SEC("uprobe/" XPU_CL_LIB ":clWaitForEvents")
int BPF_KPROBE(clWaitForEvents_entry, u32 num_events)
{
	bpf_printk("graph_ent func=clWaitForEvents args=events=%u", num_events);
	return 0;
}
XPU_CL_RETPROBE(clWaitForEvents)
