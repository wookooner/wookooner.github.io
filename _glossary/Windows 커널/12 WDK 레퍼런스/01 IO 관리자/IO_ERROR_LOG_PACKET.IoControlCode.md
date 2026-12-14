---
title: "IO_ERROR_LOG_PACKET.IoControlCode"
ko: "I/O 제어 코드"
kind: field
summary: "IRP_MJ_DEVICE_CONTROL 또는 IRP_MJ_INTERNAL_DEVICE_CONTROL IRP의 경우, 오류를 일으킨 요청의 I/O 제어 코드를 지정한다."
defined_in: "IO_ERROR_LOG_PACKET의 필드 (wdm.h)"
related: ["[[IO_ERROR_LOG_PACKET]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_error_log_packet"
---

## 공식 설명

> For an IRP_MJ_DEVICE_CONTROL or IRP_MJ_INTERNAL_DEVICE_CONTROL IRP, this member specifies the I/O control code for the request that trigged the error.

- 소속: [[IO_ERROR_LOG_PACKET]] (`wdm.h`)

## 출처

- Microsoft Learn: [IO_ERROR_LOG_PACKET](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_error_log_packet)
