---
title: "KeReleaseInStackQueuedSpinLock"
ko: "스택 큐드 스핀 락 해제"
kind: function
summary: "KeReleaseInStackQueuedSpinLock 루틴은 KeAcquireInStackQueuedSpinLock으로 획득한 큐드 스핀 락을 해제한다."
defined_in: "wdm.h · Hal.dll; Ntoskrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinstackqueuedspinlock"
---

## 공식 설명

> The KeReleaseInStackQueuedSpinLock routine releases a queued spin lock acquired by KeAcquireInStackQueuedSpinLock.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | Hal.lib; Ntoskrnl.lib · Hal.dll; Ntoskrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `LockHandle` | in | Specifies the queued spin lock handle initialized by the call to KeAcquireInStackQueuedSpinLock that acquired the lock. |  |

## 출처

- Microsoft Learn: [KeReleaseInStackQueuedSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinstackqueuedspinlock)
