---
title: "IO_ERROR_LOG_PACKET.MajorFunctionCode"
ko: "주 함수 코드"
kind: field
summary: "오류 발생 시 드라이버가 처리 중이던 IRP의 IRP_MJ_XXX 주 함수 코드를 나타낸다."
defined_in: "IO_ERROR_LOG_PACKET의 필드 (wdm.h)"
related: ["[[IO_ERROR_LOG_PACKET]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_error_log_packet"
---

## 공식 설명

> Indicates the IRP_MJ_XXX major function code of the IRP the driver was handling when the error occurred.

- 소속: [[IO_ERROR_LOG_PACKET]] (`wdm.h`)

## 출처

- Microsoft Learn: [IO_ERROR_LOG_PACKET](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_error_log_packet)
