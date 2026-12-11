---
title: "CsqAcquireLock"
ko: "큐 잠금 획득 콜백"
kind: "function"
aliases: []
summary: "취소 안전 큐가 공유 큐 상태에 접근하기 전 드라이버의 잠금을 획득한다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

취소 안전 큐가 공유 큐 상태에 접근하기 전 드라이버의 잠금을 획득한다.

## 헷갈리는 점

어떤 잠금으로 큐를 보호할지는 큐 구현의 책임이다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `CsqAcquireLock` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_acquire_lock).
