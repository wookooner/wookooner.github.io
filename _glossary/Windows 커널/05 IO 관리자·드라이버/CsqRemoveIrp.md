---
title: "CsqRemoveIrp"
ko: "드라이버 큐 제거 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "CSQ가 지정한 IRP를 드라이버가 관리하는 실제 목록에서 분리한다."
defined_in: "드라이버가 구현 · 함수 형식 IO_CSQ_REMOVE_IRP (wdm.h)"
related: ["[[IO_CSQ_REMOVE_IRP]]", "[[IRP]]"]
status: "draft"
edges: ["함수 형식 [[IO_CSQ_REMOVE_IRP]]"]
---

## 어떻게 쓰이나

CSQ가 지정한 IRP를 드라이버가 관리하는 실제 목록에서 분리한다.

## 헷갈리는 점

I/O 관리자가 제공하는 IoCsqRemoveIrp와 호출 방향이 다르다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `CsqRemoveIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_remove_irp).
