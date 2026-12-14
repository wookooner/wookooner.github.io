---
title: "AppendTailList"
ko: "리스트 꼬리에 리스트 추가"
kind: function
summary: "AppendTailList 루틴은 LIST_ENTRY 구조체로 이루어진 이중 연결 리스트를 LIST_ENTRY 구조체로 이루어진 다른 이중 연결 리스트의 꼬리에 덧붙인다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[InitializeListHead]]", "[[InsertTailList]]", "[[RemoveEntryList]]", "[[LIST_ENTRY]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-appendtaillist"
---

## 공식 설명

> The AppendTailList routine appends a doubly linked list of LIST_ENTRY structures to the tail of another doubly linked list of LIST_ENTRY structures.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` | in, out | A pointer to the head of the list to which the list pointed to by *ListToAppend* is to be appended. |  |
| `ListToAppend` | in, out | A pointer to the first entry in the list to append to the list pointed to by *ListHead*. |  |

## 출처

- Microsoft Learn: [AppendTailList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-appendtaillist)
