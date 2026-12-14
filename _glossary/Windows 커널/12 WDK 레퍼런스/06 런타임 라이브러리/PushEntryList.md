---
title: "PushEntryList"
ko: "단일 연결 리스트 항목 넣기"
kind: function
summary: "PushEntryList 루틴은 SINGLE_LIST_ENTRY 구조체로 이루어진 단일 연결 리스트의 시작 부분에 항목을 삽입한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-pushentrylist"
---

## 공식 설명

> The PushEntryList routine inserts an entry at the beginning of a singly linked list of SINGLE_LIST_ENTRY structures.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` | in, out | Pointer to the SINGLE_LIST_ENTRY structure that serves as the list header. |  |
| `Entry` | in, out | Pointer to SINGLE_LIST_ENTRY structure that represents the entry to be inserted on the list. |  |

## 출처

- Microsoft Learn: [PushEntryList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-pushentrylist)
