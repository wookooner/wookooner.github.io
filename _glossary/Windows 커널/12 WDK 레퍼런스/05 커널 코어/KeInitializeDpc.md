---
title: "KeInitializeDpc"
ko: "DPC 객체 초기화"
kind: function
summary: "KeInitializeDpc 루틴은 DPC 객체를 초기화하고 해당 객체에 CustomDpc 루틴을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializedpc"
---

## 공식 설명

> The KeInitializeDpc routine initializes a DPC object, and registers a CustomDpc routine for that object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Dpc` | out | Pointer to a KDPC structure that represents the DPC object to initialize. |  |
| `DeferredRoutine` | in | Pointer to the CustomDpc routine to associate with the DPC. |  |
| `DeferredContext` | in, optional | Specifies the value to pass as the DeferredContext parameter to CustomDpc. |  |

## 출처

- Microsoft Learn: [KeInitializeDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializedpc)
