---
title: "KeSetTargetProcessorDpc"
ko: "DPC 대상 프로세서 지정"
kind: function
summary: "KeSetTargetProcessorDpc 루틴이 DPC 루틴이 실행될 프로세서를 지정하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettargetprocessordpc"
---

## 공식 설명

> Learn how the KeSetTargetProcessorDpc routine specifies the processor that a DPC routine will be run on.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Dpc` | in, out | Pointer to the caller's DPC object, which KeInitializeDpc already initialized. |  |
| `Number` | in | Specifies the zero-based number of the target processor on which the DPC should be queued and executed. |  |

## 출처

- Microsoft Learn: [KeSetTargetProcessorDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettargetprocessordpc)
