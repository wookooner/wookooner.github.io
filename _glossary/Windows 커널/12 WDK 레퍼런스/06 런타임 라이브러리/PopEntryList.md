---
title: "PopEntryList"
ko: "단일 연결 리스트 항목 꺼내기"
kind: function
summary: "PopEntryList 루틴은 SINGLE_LIST_ENTRY 구조체로 이루어진 단일 연결 리스트에서 첫 번째 항목을 제거한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-popentrylist"
---

## 공식 설명

> The PopEntryList routine removes the first entry from a singly linked list of SINGLE_LIST_ENTRY structures.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` | in, out | Pointer to the SINGLE_LIST_ENTRY structure that represents the head of the list. |  |

## 반환값

PopEntryList returns a pointer to the entry removed from the list, or NULL if the list is currently empty.

## 출처

- Microsoft Learn: [PopEntryList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-popentrylist)
