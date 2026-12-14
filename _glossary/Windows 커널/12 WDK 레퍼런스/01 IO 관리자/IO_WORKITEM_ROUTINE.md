---
title: "IO_WORKITEM_ROUTINE"
ko: "작업 항목 루틴"
kind: function
summary: "WorkItem 루틴은 IoQueueWorkItem 루틴이 큐에 넣은 작업 항목의 처리를 수행한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoQueueWorkItem]]", "[[IoAllocateWorkItem]]", "[[IoInitializeWorkItem]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_workitem_routine"
---

## 공식 설명

> A WorkItem routine performs the processing for a work item that was queued by the IoQueueWorkItem routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at PASSIVE_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to one of the caller's device objects. | [[IoAllocateWorkItem]], [[IoInitializeWorkItem]] |
| `Context` | in, optional | Specifies driver-specific context information. | [[IoQueueWorkItem]] |

## 출처

- Microsoft Learn: [IO_WORKITEM_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_workitem_routine)
