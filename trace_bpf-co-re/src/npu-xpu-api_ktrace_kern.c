/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * Intel NPU inference tracing from the application API down to the driver.
 *
 * npu_ktrace_kern.c (ivpu ioctl / job kprobes complementing the vpu:* trace
 * events) plus xpu-api_ktrace_kern.c (Level Zero / OpenCL API uprobes of any
 * process). On the calling thread, the ivpu ioctl slices nest under the
 * zeCommandQueueExecuteCommandLists / zeFenceHostSynchronize API slices.
 */
#include "npu_ktrace_kern.c"

#define XPU_API_EMBEDDED
#include "xpu-api_ktrace_kern.c"
