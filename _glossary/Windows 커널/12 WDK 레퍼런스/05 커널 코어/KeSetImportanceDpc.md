---
title: "KeSetImportanceDpc"
ko: "DPC 중요도 지정"
kind: function
summary: "KeSetImportanceDpc 루틴이 DPC 루틴이 얼마나 빨리 실행될지를 지정하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetimportancedpc"
---

## 공식 설명

> Learn how the KeSetImportanceDpc routine specifies how soon the DPC routine is run.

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
| `Importance` | in | Specifies one of the following system-defined values to determine the behavior of KeInsertQueueDpc and IoRequestDpc when either routine is used to queue the DPC. #### LowImportance Place the DPC at the end of the DPC… |  |

## 출처

- Microsoft Learn: [KeSetImportanceDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetimportancedpc)
