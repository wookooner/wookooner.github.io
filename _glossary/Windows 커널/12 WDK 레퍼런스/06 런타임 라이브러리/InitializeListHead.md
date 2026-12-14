---
title: "InitializeListHead"
ko: "리스트 헤드 초기화"
kind: function
summary: "InitializeListHead 루틴은 이중 연결 리스트의 헤드를 나타내는 LIST_ENTRY 구조체를 초기화한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-initializelisthead"
---

## 공식 설명

> The InitializeListHead routine initializes a LIST_ENTRY structure that represents the head of a doubly linked list.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` | out | Pointer to a LIST_ENTRY structure that serves as the list header. |  |

## 출처

- Microsoft Learn: [InitializeListHead](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-initializelisthead)
