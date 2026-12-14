---
title: "IsListEmpty"
ko: "리스트 비어 있음 확인"
kind: function
summary: "IsListEmpty 루틴은 LIST_ENTRY 구조체로 이루어진 이중 연결 리스트가 비어 있는지 여부를 나타낸다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-islistempty"
---

## 공식 설명

> The IsListEmpty routine indicates whether a doubly linked list of LIST_ENTRY structures is empty.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` | in | Pointer to a LIST_ENTRY structure that represents the head of the list. |  |

## 반환값

IsListEmpty returns TRUE if there are currently no entries in the list and FALSE otherwise.

## 출처

- Microsoft Learn: [IsListEmpty](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-islistempty)
