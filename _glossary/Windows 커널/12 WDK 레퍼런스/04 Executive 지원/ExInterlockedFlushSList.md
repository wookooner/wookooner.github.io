---
title: "ExInterlockedFlushSList"
ko: "SList 전체 항목 제거"
kind: function
summary: "ExInterlockedFlushSList 루틴은 순서가 있는 단일 연결 리스트의 모든 항목을 원자적으로 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedflushslist"
---

## 공식 설명

> The ExInterlockedFlushSList routine atomically removes all entries from a sequenced singly linked list.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` | in, out | A pointer to the SLIST_HEADER structure that serves as the header for the sequenced singly linked list. |  |

## 반환값

If there were entries on the specified list, ExInterlockedFlushSList returns a pointer to the first SLIST_ENTRY structure that was an entry on the list; otherwise, it returns NULL.

## 출처

- Microsoft Learn: [ExInterlockedFlushSList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedflushslist)
