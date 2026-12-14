---
title: "KeAcquireSpinLockRaiseToDpc"
ko: "스핀 락 획득(DPC로 상승)"
kind: function
summary: "KeAcquireSpinLockRaiseToDpc 루틴은 KeAcquireSpinLock 루틴의 더 빠른 버전이다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeAcquireInStackQueuedSpinLock]]", "[[KeAcquireSpinLock]]", "[[KeInitializeSpinLock]]", "[[KeReleaseSpinLock]]", "[[KeTryToAcquireSpinLockAtDpcLevel]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirespinlockraisetodpc"
---

## 공식 설명

> The KeAcquireSpinLockRaiseToDpc routine is a faster version of the KeAcquireSpinLock routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows 2000 64-bit |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out |  |  |

## 반환값

KeAcquireSpinLockRaiseToDpc returns the current IRQL at the time the routine is called.

## 출처

- Microsoft Learn: [KeAcquireSpinLockRaiseToDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirespinlockraisetodpc)
