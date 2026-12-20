/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * IPU7 ISYS camera ingress -> Intel NPU inference end-to-end tracing.
 *
 * ipu7-isys_ktrace_kern.c (ISYS firmware FSM, VB2 buffers, PHY) plus
 * npu_ktrace_kern.c (NPU kprobes complementing the vpu:* trace events) and
 * an "ipu7_isys_frame_ready:" record each time a camera frame lands in
 * memory (ipu7_isys_queue_buf_ready(), ISYS firmware STREAM_CAPTURE_DONE /
 * PIN_DATA_READY response, just before vb2_buffer_done).
 *
 * There is no explicit link between a V4L2 buffer and an NPU job: the
 * catapult npu_parser attributes each vpu:job to the latest camera frame
 * ready before its submit ioctl (capture -> pre-process -> infer loop) and
 * derives the cam_to_npu_submit/us and cam_to_npu_done/us counters.
 */
#include "ipu7-isys_ktrace_kern.c"

#define NPU_KTRACE_EMBEDDED
#include "npu_ktrace_kern.c"

/*
 * Camera frame ingress: the ISYS firmware reported the output pin buffer
 * done. The VB2 sequence is computed from the SOF sequence counter, which
 * is the current stream sequence - 1 once the frame has been captured.
 */
SEC("kprobe/ipu7_isys_queue_buf_ready")
int BPF_KPROBE(ipu7_isys_queue_buf_ready_entry,
	       struct ipu7_isys_stream___local *stream,
	       struct ipu7_insys_resp___local *info)
{
	atomic_t sequence = {};
	u8 stream_id = 0;

	BPF_CORE_READ_INTO(&sequence, stream, sequence);
	BPF_CORE_READ_INTO(&stream_id, info, stream_id);

	bpf_printk("ipu7_isys_frame_ready: stream=%u sequence=%u",
		   stream_id, (u32)sequence.counter - 1);
	return 0;
}
