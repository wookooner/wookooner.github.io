---
title: "ExInitializeWorkItem"
ko: "작업 항목 초기화"
kind: function
summary: "ExInitializeWorkItem은 시스템 작업자 스레드가 제어권을 받을 때 실행되도록 큐에 넣을, 호출자가 제공한 컨텍스트와 콜백 루틴으로 작업 큐 항목을 초기화한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExFreePool]]", "[[ExFreePoolWithTag]]", "[[ExQueueWorkItem]]", "[[IoAllocateWorkItem]]", "[[IoFreeWorkItem]]", "[[IoQueueWorkItem]]", "[[WORK_QUEUE_ITEM]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializeworkitem"
---

## 공식 설명

> ExInitializeWorkItem initializes a work-queue item with a caller-supplied context and callback routine to be queued for execution when a system worker thread is given control.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Item` | in | Pointer to a caller-allocated WORK_QUEUE_ITEM structure to be initialized. | [[ExFreePool]], [[ExFreePoolWithTag]] |
| `Routine` | in | Pointer to a caller-defined routine that will be called to process the work item. |  |
| `Context` | in | Pointer to caller-supplied context information to be passed to the callback routine specified in the *Routine* parameter. |  |

## 출처

- Microsoft Learn: [ExInitializeWorkItem](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializeworkitem)
