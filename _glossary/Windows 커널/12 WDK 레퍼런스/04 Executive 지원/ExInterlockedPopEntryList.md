---
title: "ExInterlockedPopEntryList"
ko: "단일 연결 리스트 항목 팝"
kind: function
summary: "ExInterlockedPopEntryList 루틴은 SINGLE_LIST_ENTRY 구조체의 단일 연결 리스트 맨 앞에서 항목을 원자적으로 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedpopentrylist"
---

## 공식 설명

> The ExInterlockedPopEntryList routine atomically removes an entry from the beginning of a singly linked list of SINGLE_LIST_ENTRY structures.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` | in, out | A pointer to the SINGLE_LIST_ENTRY structure that serves as the list header. |  |
| `Lock` | in, out | A pointer to a KSPIN_LOCK structure that serves as the spin lock used to synchronize access to the list. |  |

## 반환값

ExInterlockedPopEntryList returns a pointer to the SINGLE_LIST_ENTRY structure removed from the list.

## 출처

- Microsoft Learn: [ExInterlockedPopEntryList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedpopentrylist)
