---
title: "ExInterlockedPopEntrySList"
ko: "SList 항목 팝"
kind: function
summary: "ExInterlockedPopEntrySList 루틴은 순서가 있는 단일 연결 리스트에서 첫 번째 항목을 원자적으로 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedpopentryslist"
---

## 공식 설명

> The ExInterlockedPopEntrySList routine atomically removes the first entry from a sequenced singly linked list.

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
| `Lock` | in, out | A pointer to a KSPIN_LOCK structure that serves as the spin lock used to synchronize access to the list. |  |

## 반환값

ExInterlockedPopEntrySList returns a pointer to the first SLIST_ENTRY structure on the list.

## 출처

- Microsoft Learn: [ExInterlockedPopEntrySList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedpopentryslist)
