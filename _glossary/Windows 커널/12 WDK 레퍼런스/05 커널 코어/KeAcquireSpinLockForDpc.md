---
title: "KeAcquireSpinLockForDpc"
ko: "DPC용 스핀 락 획득"
kind: function
summary: "KeAcquireSpinLockForDpc 루틴에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeInitializeSpinLock]]", "[[KeReleaseSpinLockForDpc]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirespinlockfordpc"
---

## 공식 설명

> Learn more about the KeAcquireSpinLockForDpc routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows Vista |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out |  |  |

## 반환값

KeAcquireSpinLockForDpc returns the current IRQL at the time the routine is called.

## 출처

- Microsoft Learn: [KeAcquireSpinLockForDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirespinlockfordpc)
