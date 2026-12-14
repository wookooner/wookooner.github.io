---
title: "IoInitializeWorkItem"
ko: "작업 항목 초기화"
kind: function
summary: "IoInitializeWorkItem 루틴은 호출자가 이미 할당한 작업 항목을 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializeworkitem"
---

## 공식 설명

> The IoInitializeWorkItem routine initializes a work item that the caller has already allocated.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `IoObject` | in | Pointer to the caller's driver object or to one of the caller's device objects. |  |
| `IoWorkItem` | in | Pointer to the IO_WORKITEM structure to initialize. |  |

## 출처

- Microsoft Learn: [IoInitializeWorkItem](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializeworkitem)
