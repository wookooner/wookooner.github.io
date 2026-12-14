---
title: "ExInterlockedPushEntrySList"
ko: "SList 항목 푸시"
kind: function
summary: "ExInterlockedPushEntrySList 루틴은 순서가 있는 단일 연결 리스트 맨 앞에 항목을 원자적으로 삽입한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedpushentryslist"
---

## 공식 설명

> The ExInterlockedPushEntrySList routine atomically inserts an entry at the beginning of a sequenced singly linked list.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ListHead` |  |  |  |
| `ListEntry` |  |  |  |
| `Lock` | in, out | A pointer to a KSPIN_LOCK structure that serves as the spin lock used to synchronize access to the list. |  |

## 반환값

If there were entries on the specified list, ExInterlockedPushEntrySList returns a pointer to the first SLIST_ENTRY structure that was an entry on the list; otherwise, it returns NULL.

## 출처

- Microsoft Learn: [ExInterlockedPushEntrySList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedpushentryslist)
