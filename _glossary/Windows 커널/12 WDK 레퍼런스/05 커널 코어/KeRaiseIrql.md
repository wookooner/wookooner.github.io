---
title: "KeRaiseIrql"
ko: "IRQL 상승"
kind: function
summary: "KeRaiseIrql 루틴은 하드웨어 우선순위를 지정한 IRQL 값으로 올려 현재 프로세서에서 동일하거나 낮은 IRQL의 인터럽트를 마스킹한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keraiseirql"
---

## 공식 설명

> The KeRaiseIrql routine raises the hardware priority to the specified IRQL value, thereby masking off interrupts of equivalent or lower IRQL on the current processor.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | Hal.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `a` | in | The NewIrql parameter specifies the new KIRQL value to which the hardware priority is to be raised. |  |
| `b` | out | The OldIrql parameter is a pointer to the storage for the original (unraised) KIRQL value to be used in a subsequent call to KeLowerIrql. |  |

## 출처

- Microsoft Learn: [KeRaiseIrql](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keraiseirql)
