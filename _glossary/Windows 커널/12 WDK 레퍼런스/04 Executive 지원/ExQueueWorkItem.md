---
title: "ExQueueWorkItem"
ko: "작업 항목 큐에 삽입"
kind: function
summary: "ExQueueWorkItem은 지정한 작업 항목을 큐에 삽입하며, 시스템 작업자 스레드가 이 항목을 꺼내 호출자가 ExInitializeWorkItem에 제공한 루틴에 제어권을 넘긴다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExFreePool]]", "[[ExFreePoolWithTag]]", "[[IoAllocateWorkItem]]", "[[IoFreeWorkItem]]", "[[IoQueueWorkItem]]", "[[WORK_QUEUE_ITEM]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exqueueworkitem"
---

## 공식 설명

> ExQueueWorkItem inserts a given work item into a queue from which a system worker thread removes the item and gives control to the routine that the caller supplied to ExInitializeWorkItem.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `WorkItem` | in, out | Pointer to the work item. |  |
| `QueueType` | in | Specifies the queue into which the work item pointed to by *WorkItem* is to be inserted. *QueueType* can be either of the following: \| Value \| Meaning \| \|---\|---\| \| CriticalWorkQueue \| Insert the *WorkItem* into the… |  |

## 출처

- Microsoft Learn: [ExQueueWorkItem](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exqueueworkitem)
