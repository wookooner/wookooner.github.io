---
title: "KeReleaseSpinLockForDpc"
ko: "DPC용 스핀 락 해제"
kind: function
summary: "KeReleaseSpinLockForDpc 루틴은 KeAcquireSpinLockForDpc를 호출해 획득한 스핀 락을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasespinlockfordpc"
---

## 공식 설명

> The KeReleaseSpinLockForDpc routine releases a spin lock that was acquired by calling KeAcquireSpinLockForDpc.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out | Pointer to the spin lock that KeAcquireSpinLockForDpc acquired. |  |
| `OldIrql` | in | Specifies the IRQL that was current when the spin lock was acquired. |  |

## 출처

- Microsoft Learn: [KeReleaseSpinLockForDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasespinlockfordpc)
