---
title: "KeAcquireInterruptSpinLock"
ko: "인터럽트 스핀 락 획득"
kind: function
summary: "KeAcquireInterruptSpinLock 루틴에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[IoConnectInterrupt]]", "[[KeReleaseInterruptSpinLock]]", "[[KeSynchronizeExecution]]", "[[IoConnectInterruptEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireinterruptspinlock"
---

## 공식 설명

> Learn more about the KeAcquireInterruptSpinLock routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DIRQL |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Interrupt` | in, out |  |  |

## 반환값

KeAcquireInterruptSpinLock returns the current IRQL at the time the routine is called.

## 출처

- Microsoft Learn: [KeAcquireInterruptSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireinterruptspinlock)
