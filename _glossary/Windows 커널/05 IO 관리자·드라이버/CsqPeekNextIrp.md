---
title: "CsqPeekNextIrp"
ko: "다음 큐 항목 검색 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "주어진 시작점과 검색 컨텍스트를 기준으로 다음 대기 IRP를 찾는다."
defined_in: "드라이버가 구현 · 함수 형식 IO_CSQ_PEEK_NEXT_IRP (wdm.h)"
related: ["[[IO_CSQ_PEEK_NEXT_IRP]]", "[[IRP]]"]
status: "draft"
edges: ["함수 형식 [[IO_CSQ_PEEK_NEXT_IRP]]"]
---

## 어떻게 쓰이나

주어진 시작점과 검색 컨텍스트를 기준으로 다음 대기 IRP를 찾는다.

## 헷갈리는 점

찾아보는 것과 목록에서 실제로 빼는 것은 다른 콜백이다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `CsqPeekNextIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_peek_next_irp).
