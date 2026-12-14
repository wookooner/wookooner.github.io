---
title: "IoFreeWorkItem"
ko: "작업 항목 해제"
kind: function
summary: "IoFreeWorkItem 루틴은 IoAllocateWorkItem이 할당한 작업 항목을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreeworkitem"
---

## 공식 설명

> The IoFreeWorkItem routine frees a work item that was allocated by IoAllocateWorkItem.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `IoWorkItem` | in | Pointer to an IO_WORKITEM structure that was returned by a previous call to IoAllocateWorkItem. |  |

## 출처

- Microsoft Learn: [IoFreeWorkItem](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreeworkitem)
