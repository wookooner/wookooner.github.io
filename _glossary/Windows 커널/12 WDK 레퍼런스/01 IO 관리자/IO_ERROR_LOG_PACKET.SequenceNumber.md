---
title: "IO_ERROR_LOG_PACKET.SequenceNumber"
ko: "시퀀스 번호"
kind: field
summary: "현재 IRP에 대해 드라이버가 할당한 시퀀스 번호를 지정하며, 해당 요청의 수명 동안 일정해야 한다."
defined_in: "IO_ERROR_LOG_PACKET의 필드 (wdm.h)"
related: ["[[IO_ERROR_LOG_PACKET]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_error_log_packet"
---

## 공식 설명

> Specifies a driver-assigned sequence number for the current IRP, which should be constant for the life of a given request.

- 소속: [[IO_ERROR_LOG_PACKET]] (`wdm.h`)

## 출처

- Microsoft Learn: [IO_ERROR_LOG_PACKET](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_error_log_packet)
