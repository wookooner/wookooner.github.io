---
title: "InsertHeadList"
ko: "리스트 헤드에 항목 삽입"
kind: function
summary: "InsertHeadList 루틴은 LIST_ENTRY 구조체로 이루어진 이중 연결 리스트의 헤드에 항목을 삽입한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-insertheadlist"
---

## 공식 설명

> The InsertHeadList routine inserts an entry at the head of a doubly linked list of LIST_ENTRY structures.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` | in, out | Pointer to the LIST_ENTRY structure that represents the head of the list. |  |
| `Entry` | in, out | Pointer to a LIST_ENTRY structure that represents the entry to be inserted into the list. |  |

## 출처

- Microsoft Learn: [InsertHeadList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-insertheadlist)
