---
title: "Spin lock"
ko: "스핀 잠금"
kind: "concept"
aliases: ["Spinlock"]
summary: "짧은 임계 구역에서 공유 상태를 보호하며 경쟁 시 프로세서에서 대기하는 잠금이다."
defined_in: "Windows 커널 실행 문맥"
related: ["[[IRQL]]"]
status: "draft"
---

## 어떻게 쓰이나

짧은 임계 구역에서 공유 상태를 보호하며 경쟁 시 프로세서에서 대기하는 잠금이다.

## 헷갈리는 점

스레드를 잠들게 하는 대기 가능 잠금과 다르다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `Spin lock` 표기를 확인한다.
