---
title: "WORK_QUEUE_ITEM"
ko: "작업 큐 항목"
kind: struct
summary: "WORK_QUEUE_ITEM 구조체는 시스템 작업 큐에 작업 항목을 게시하는 데 사용된다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExQueueWorkItem]]", "[[IoAllocateWorkItem]]", "[[IoFreeWorkItem]]", "[[IoQueueWorkItem]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_work_queue_item"
---

## 공식 설명

> The WORK_QUEUE_ITEM structure is used to post a work items to a system work queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[WORK_QUEUE_ITEM.List|List]] — 이중 연결 리스트
- [[WORK_QUEUE_ITEM.WorkerRoutine|WorkerRoutine]] — 작업자 콜백 루틴
- [[WORK_QUEUE_ITEM.Parameter|Parameter]] — 콜백 컨텍스트

## 출처

- Microsoft Learn: [WORK_QUEUE_ITEM](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_work_queue_item)
