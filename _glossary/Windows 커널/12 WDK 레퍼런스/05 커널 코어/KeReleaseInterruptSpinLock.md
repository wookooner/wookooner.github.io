---
title: "KeReleaseInterruptSpinLock"
ko: "인터럽트 스핀 락 해제"
kind: function
summary: "KeReleaseInterruptSpinLock 루틴은 KeAcquireInterruptSpinLock으로 획득한 인터럽트 스핀 락을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinterruptspinlock"
---

## 공식 설명

> The KeReleaseInterruptSpinLock routine releases an interrupt spin lock acquired by KeAcquireInterruptSpinLock.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Interrupt` | in, out | Specifies the value of the Interrupt parameter passed to KeAcquireInterruptSpinLock. |  |
| `OldIrql` | in | Specifies the IRQL value returned by KeAcquireInterruptSpinLock. |  |

## 출처

- Microsoft Learn: [KeReleaseInterruptSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinterruptspinlock)
