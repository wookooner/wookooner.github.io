---
title: "KeRundownQueue"
ko: "큐 객체 정리"
kind: function
summary: "KeRundownQueue 루틴은 큐 객체를 정리하며 큐에 있는 항목을 비운다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[ntoskrnl.exe]]"
related: ["[[KeInitializeQueue]]", "[[KeRemoveQueue]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kerundownqueue"
---

## 공식 설명

> The KeRundownQueue routine cleans up a queue object, flushing any queued entries.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Queue` | in, out | Pointer to an initialized queue object for which the caller provides resident storage in nonpaged pool. |  |

## 반환값

If the queue is empty, KeRundownQueue returns NULL; otherwise, it returns the address of the first entry in the queue.

## 출처

- Microsoft Learn: [KeRundownQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kerundownqueue)
