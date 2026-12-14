---
title: "KeInsertQueue"
ko: "큐 꼬리에 항목 삽입"
kind: function
summary: "KeInsertQueue 루틴은 항목으로 스레드 대기를 즉시 충족할 수 없는 경우 지정한 큐의 꼬리에 항목을 삽입한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinsertqueue"
---

## 공식 설명

> The KeInsertQueue routine inserts an entry at the tail of the given queue if it cannot immediately use the entry to satisfy a thread wait.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Queue` | in, out | Pointer to an initialized queue object for which the caller provides resident storage in nonpaged pool. |  |
| `Entry` | in, out | Pointer to an entry to be queued. |  |

## 반환값

KeInsertQueue returns the previous signal state of the given Queue.

## 출처

- Microsoft Learn: [KeInsertQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinsertqueue)
