---
title: "ExInterlockedInsertHeadList"
ko: "이중 연결 리스트 앞에 삽입"
kind: function
summary: "ExInterlockedInsertHeadList 루틴은 LIST_ENTRY 구조체의 이중 연결 리스트 맨 앞에 항목을 원자적으로 삽입한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedinsertheadlist"
---

## 공식 설명

> The ExInterlockedInsertHeadList routine atomically inserts an entry at the beginning of a doubly linked list of LIST_ENTRY structures.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` | in, out | A pointer to the LIST_ENTRY structure that serves as the list header. |  |
| `ListEntry` | in, out | A pointer to the LIST_ENTRY structure that represents the entry to be inserted into the list. |  |
| `Lock` | in, out | A pointer to a KSPIN_LOCK structure that serves as the spin lock used to synchronize access to the list. |  |

## 반환값

ExInterlockedInsertHeadList returns a pointer to the first entry of the list before the new entry was inserted.

## 출처

- Microsoft Learn: [ExInterlockedInsertHeadList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedinsertheadlist)
