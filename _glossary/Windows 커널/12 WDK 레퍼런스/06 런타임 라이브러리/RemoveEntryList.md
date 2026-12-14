---
title: "RemoveEntryList"
ko: "리스트 항목 제거"
kind: function
summary: "RemoveEntryList 루틴은 LIST_ENTRY 구조체로 이루어진 이중 연결 리스트에서 항목 하나를 제거한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[InitializeListHead]]", "[[IsListEmpty]]", "[[RemoveHeadList]]", "[[RemoveTailList]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-removeentrylist"
---

## 공식 설명

> The RemoveEntryList routine removes an entry from a doubly linked list of LIST_ENTRY structures.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Entry` | in | Pointer to the LIST_ENTRY structure that represents the entry to be removed. |  |

## 반환값

RemoveEntryList returns TRUE if, after removal of the designated entry, the list is empty.

## 출처

- Microsoft Learn: [RemoveEntryList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-removeentrylist)
