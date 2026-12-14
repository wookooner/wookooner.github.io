---
title: "KeInitializeThreadedDpc"
ko: "스레드 DPC 객체 초기화"
kind: function
summary: "KeInitializeThreadedDpc 루틴은 threaded DPC 객체를 초기화하고 해당 객체에 CustomThreadedDpc 루틴을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KDEFERRED_ROUTINE]]", "[[KeInsertQueueDpc]]", "[[KeRemoveQueueDpc]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializethreadeddpc"
---

## 공식 설명

> The KeInitializeThreadedDpc routine initializes a threaded DPC object, and registers a CustomThreadedDpc routine for that object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Dpc` | out | Pointer to a KDPC structure that represents the DPC object to initialize. |  |
| `DeferredRoutine` | in | Pointer to the *CustomThreadedDpc* routine to associate with the DPC. |  |
| `DeferredContext` | in, optional | Specifies the value to pass as the *DeferredContext* parameter to *CustomThreadedDpc*. |  |

## 출처

- Microsoft Learn: [KeInitializeThreadedDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializethreadeddpc)
