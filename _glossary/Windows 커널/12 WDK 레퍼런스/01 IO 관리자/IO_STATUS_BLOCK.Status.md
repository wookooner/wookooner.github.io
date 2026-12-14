---
title: "IO_STATUS_BLOCK.Status"
ko: "완료 상태"
kind: field
summary: "완료 상태이며, 요청한 작업이 성공적으로 완료되면 STATUS_SUCCESS, 그렇지 않으면 정보, 경고 또는 오류 STATUS_XXX 값이다."
defined_in: "IO_STATUS_BLOCK의 필드 (wdm.h)"
related: ["[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_status_block"
---

## 공식 설명

> This is the completion status, either STATUS_SUCCESS if the requested operation was completed successfully or an informational, warning, or error STATUS_XXX value.

- 소속: [[IO_STATUS_BLOCK]] (`wdm.h`)

## 출처

- Microsoft Learn: [IO_STATUS_BLOCK](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_status_block)
