---
title: "KeSetTargetProcessorDpcEx"
ko: "DPC 대상 프로세서 지정(Ex)"
kind: function
summary: "KeSetTargetProcessorDpcEx 루틴은 DPC 루틴이 실행될 프로세서를 지정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettargetprocessordpcex"
---

## 공식 설명

> The KeSetTargetProcessorDpcEx routine specifies the processor that a DPC routine will run on.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 7. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Dpc` | in, out | A pointer to the caller's DPC object. |  |
| `ProcNumber` | in | A pointer to a caller-allocated PROCESSOR_NUMBER structure that identifies the target processor on which the DPC will be queued and executed. |  |

## 반환값

KeSetTargetProcessorDpcEx returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [KeSetTargetProcessorDpcEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettargetprocessordpcex)
