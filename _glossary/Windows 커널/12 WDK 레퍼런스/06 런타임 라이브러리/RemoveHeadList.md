---
title: "RemoveHeadList"
ko: "리스트 헤드 항목 제거"
kind: function
summary: "RemoveHeadList 루틴은 LIST_ENTRY 구조체로 이루어진 이중 연결 리스트의 시작 부분에서 항목을 제거한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-removeheadlist"
---

## 공식 설명

> The RemoveHeadList routine removes an entry from the beginning of a doubly linked list of LIST_ENTRY structures.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` | in, out | Pointer to the LIST_ENTRY structure that serves as the list header. |  |

## 반환값

RemoveHeadList returns a pointer to the entry removed from the list.

## 출처

- Microsoft Learn: [RemoveHeadList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-removeheadlist)
