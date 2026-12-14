---
title: "KeInitializeSpinLock"
ko: "스핀 락 변수 초기화"
kind: function
summary: "KeInitializeSpinLock 루틴은 KSPIN_LOCK 형식의 변수를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeAcquireInStackQueuedSpinLock]]", "[[KeAcquireInStackQueuedSpinLockAtDpcLevel]]", "[[KeAcquireSpinLock]]", "[[KeAcquireSpinLockAtDpcLevel]]", "[[KeReleaseInStackQueuedSpinLock]]", "[[KeReleaseInStackQueuedSpinLockFromDpcLevel]]", "[[KeReleaseSpinLock]]", "[[KeReleaseSpinLockFromDpcLevel]]", "[[DRIVER_ADD_DEVICE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializespinlock"
---

## 공식 설명

> The KeInitializeSpinLock routine initializes a variable of type KSPIN_LOCK.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | out | Pointer to a spin lock, for which the caller must provide the storage. |  |

## 출처

- Microsoft Learn: [KeInitializeSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializespinlock)
