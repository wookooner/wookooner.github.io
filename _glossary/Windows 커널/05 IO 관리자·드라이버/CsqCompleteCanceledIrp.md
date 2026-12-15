---
title: "CsqCompleteCanceledIrp"
ko: "취소된 큐 요청 완료 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "취소 안전 큐에서 제거된 취소 요청에 대해 드라이버가 완료 처리를 수행한다."
defined_in: "드라이버가 구현 · 함수 형식 IO_CSQ_COMPLETE_CANCELED_IRP (wdm.h)"
related: ["[[IO_CSQ_COMPLETE_CANCELED_IRP]]", "[[IRP]]"]
status: "draft"
edges: ["함수 형식 [[IO_CSQ_COMPLETE_CANCELED_IRP]]"]
---

## 어떻게 쓰이나

취소 안전 큐에서 제거된 취소 요청에 대해 드라이버가 완료 처리를 수행한다.

## 헷갈리는 점

정상 처리를 위해 꺼낸 요청과 취소되어 넘겨받은 요청의 경로를 구분한다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `CsqCompleteCanceledIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_complete_canceled_irp).
