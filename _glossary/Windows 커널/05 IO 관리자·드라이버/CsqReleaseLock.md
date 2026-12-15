---
title: "CsqReleaseLock"
ko: "큐 잠금 해제 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "큐 조작을 마친 뒤 대응하는 잠금을 해제한다."
defined_in: "드라이버가 구현 · 함수 형식 IO_CSQ_RELEASE_LOCK (wdm.h)"
related: ["[[IO_CSQ_RELEASE_LOCK]]", "[[IRP]]"]
status: "draft"
edges: ["함수 형식 [[IO_CSQ_RELEASE_LOCK]]"]
---

## 어떻게 쓰이나

큐 조작을 마친 뒤 대응하는 잠금을 해제한다.

## 헷갈리는 점

IRP의 수명 종료나 버퍼 해제를 의미하지 않는다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `CsqReleaseLock` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_release_lock).
