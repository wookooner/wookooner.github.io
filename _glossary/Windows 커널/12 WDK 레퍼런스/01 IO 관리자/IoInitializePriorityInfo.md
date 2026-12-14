---
title: "IoInitializePriorityInfo"
ko: "IO_PRIORITY_INFO 초기화"
kind: function
summary: "IoInitializePriorityInfo 루틴은 IO_PRIORITY_INFO 형식의 구조체를 초기화한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioinitializepriorityinfo"
---

## 공식 설명

> The IoInitializePriorityInfo routine initializes a structure of type IO_PRIORITY_INFO.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | This routine is available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PriorityInfo` | in | Pointer to a structure, of type IO_PRIORITY_INFO, to be initialized. |  |

## 출처

- Microsoft Learn: [IoInitializePriorityInfo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioinitializepriorityinfo)
