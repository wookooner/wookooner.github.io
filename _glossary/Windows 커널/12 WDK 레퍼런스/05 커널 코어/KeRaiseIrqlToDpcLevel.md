---
title: "KeRaiseIrqlToDpcLevel"
ko: "IRQL을 DISPATCH_LEVEL로 상승"
kind: function
summary: "KeRaiseIrqlToDpcLevel 루틴이 하드웨어 우선순위를 IRQL = DISPATCH_LEVEL로 올려 현재 프로세서에서 동일하거나 낮은 IRQL의 인터럽트를 마스킹하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeGetCurrentIrql]]", "[[KeLowerIrql]]", "[[KeRaiseIrql]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keraiseirqltodpclevel"
---

## 공식 설명

> Learn how the KeRaiseIrqlToDpcLevel routine raises the hardware priority to IRQL = DISPATCH_LEVEL, thereby masking off interrupts of equivalent or lower IRQL on the current processor.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | Hal.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

KeRaiseIrqlToDpcLevel returns the IRQL at which the call occurred.

## 출처

- Microsoft Learn: [KeRaiseIrqlToDpcLevel](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keraiseirqltodpclevel)
