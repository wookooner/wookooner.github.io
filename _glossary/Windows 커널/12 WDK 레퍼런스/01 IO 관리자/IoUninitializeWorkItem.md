---
title: "IoUninitializeWorkItem"
ko: "작업 항목 초기화 해제"
kind: function
summary: "IoUninitializeWorkItem 루틴은 IoInitializeWorkItem이 초기화한 작업 항목의 초기화를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iouninitializeworkitem"
---

## 공식 설명

> The IoUninitializeWorkItem routine uninitializes a work item that was initialized by IoInitializeWorkItem.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `IoWorkItem` | in | Pointer to the IO_WORKITEM structure to uninitialize. |  |

## 출처

- Microsoft Learn: [IoUninitializeWorkItem](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iouninitializeworkitem)
