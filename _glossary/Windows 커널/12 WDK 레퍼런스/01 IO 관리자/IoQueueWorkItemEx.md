---
title: "IoQueueWorkItemEx"
ko: "작업 항목 큐 삽입(Ex)"
kind: function
summary: "IoQueueWorkItemEx 루틴은 WorkItemEx 루틴을 작업 항목에 연결하고, 시스템 작업자 스레드가 나중에 처리하도록 작업 항목을 큐에 삽입한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoQueueWorkItem]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioqueueworkitemex"
---

## 공식 설명

> The IoQueueWorkItemEx routine associates a WorkItemEx routine with a work item, and it inserts the work item into a queue for later processing by a system worker thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `IoWorkItem` | in | Pointer to an IO_WORKITEM structure that was allocated by IoAllocateWorkItem or initialized by IoInitializeWorkItem. |  |
| `WorkerRoutine` | in | Pointer to a WorkItemEx routine. |  |
| `QueueType` | in | Specifies a WORK_QUEUE_TYPE value that stipulates the type of system worker thread to handle the work item. |  |
| `Context` | in, optional | Specifies driver-specific information for the work item. |  |

## 출처

- Microsoft Learn: [IoQueueWorkItemEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioqueueworkitemex)
