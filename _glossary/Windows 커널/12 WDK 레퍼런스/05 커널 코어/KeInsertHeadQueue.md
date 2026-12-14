---
title: "KeInsertHeadQueue"
ko: "큐 머리에 항목 삽입"
kind: function
summary: "KeInsertHeadQueue 루틴은 항목으로 스레드 대기를 즉시 충족할 수 없는 경우 지정한 큐의 머리에 항목을 삽입한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinsertheadqueue"
---

## 공식 설명

> The KeInsertHeadQueue routine inserts an entry at the head of the given queue if it cannot immediately use the entry to satisfy a thread wait.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Queue` | in, out | Pointer to an initialized queue object for which the caller provides resident storage in nonpaged pool. |  |
| `Entry` | in, out | Pointer to the queue entry that is to be inserted. |  |

## 반환값

KeInsertHeadQueue returns the previous signal state of the given queue.

## 출처

- Microsoft Learn: [KeInsertHeadQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinsertheadqueue)
