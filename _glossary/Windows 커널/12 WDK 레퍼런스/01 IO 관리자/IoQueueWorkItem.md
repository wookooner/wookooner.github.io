---
title: "IoQueueWorkItem"
ko: "작업 항목 큐에 넣기"
kind: function
summary: "작업 항목에 WorkItem 루틴을 연결하고, 시스템 작업자 스레드가 나중에 처리하도록 큐에 넣는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioqueueworkitem"
---

## 공식 설명

> The IoQueueWorkItem routine associates a WorkItem routine with a work item, and it inserts the work item into a queue for later processing by a system worker thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `IoWorkItem` | in | Pointer to an IO_WORKITEM structure that was allocated by IoAllocateWorkItem or initialized by IoInitializeWorkItem. |  |
| `WorkerRoutine` | in | Pointer to a WorkItem routine. |  |
| `QueueType` | in | Specifies a WORK_QUEUE_TYPE value that stipulates the type of system worker thread to handle the work item. |  |
| `Context` | in, optional | Specifies driver-specific information for the work item. |  |

## 출처

- Microsoft Learn: [IoQueueWorkItem](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioqueueworkitem)
