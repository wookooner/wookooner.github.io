---
title: "KeReleaseInStackQueuedSpinLockFromDpcLevel"
ko: "DPC 레벨 스택 큐드 스핀 락 해제"
kind: function
summary: "KeReleaseInStackQueuedSpinLockFromDpcLevel 루틴은 KeAcquireInStackQueuedSpinLockAtDpcLevel로 획득한 큐드 스핀 락을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeAcquireInStackQueuedSpinLockAtDpcLevel]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinstackqueuedspinlockfromdpclevel"
---

## 공식 설명

> The KeReleaseInStackQueuedSpinLockFromDpcLevel routine releases a queued spin lock acquired by KeAcquireInStackQueuedSpinLockAtDpcLevel.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `LockHandle` | in | Specifies the queued spin lock handle initialized by the call to KeAcquireInStackQueuedSpinLockAtDpcLevel that acquired the lock. | [[KeAcquireInStackQueuedSpinLockAtDpcLevel]] |

## 출처

- Microsoft Learn: [KeReleaseInStackQueuedSpinLockFromDpcLevel](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinstackqueuedspinlockfromdpclevel)
