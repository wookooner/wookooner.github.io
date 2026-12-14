---
title: "IO_WORKITEM_ROUTINE_EX"
ko: "작업 항목 루틴(확장)"
kind: function
summary: "WorkItemEx 루틴은 IoQueueWorkItemEx 또는 IoTryQueueWorkItem 루틴이 큐에 넣은 작업 항목의 처리를 수행한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoInitializeWorkItem]]", "[[IoQueueWorkItemEx]]", "[[IoAllocateWorkItem]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_workitem_routine_ex"
---

## 공식 설명

> A WorkItemEx routine performs the processing for a work item that was queued by the IoQueueWorkItemEx or IoTryQueueWorkItem routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at PASSIVE_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `IoObject` | in | Pointer to the caller's driver object or to one of the caller's device objects. | [[IoAllocateWorkItem]], [[IoInitializeWorkItem]] |
| `Context` | in, optional | Specifies driver-specific context information. | [[IoQueueWorkItemEx]] |
| `IoWorkItem` | in | Pointer to the IO_WORKITEM structure for the work item. | [[IoQueueWorkItemEx]] |

## 출처

- Microsoft Learn: [IO_WORKITEM_ROUTINE_EX](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_workitem_routine_ex)
