---
title: "KeInitializeQueue"
ko: "큐 객체 초기화"
kind: function
summary: "KeInitializeQueue 루틴은 스레드가 항목을 기다릴 수 있는 큐 객체를 초기화한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinitializequeue"
---

## 공식 설명

> The KeInitializeQueue routine initializes a queue object on which threads can wait for entries.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Queue` | out | Pointer to a KQUEUE structure for which the caller must provide resident storage in nonpaged pool. |  |
| `Count` | in | The maximum number of threads for which the waits on the queue object can be satisfied concurrently. |  |

## 출처

- Microsoft Learn: [KeInitializeQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinitializequeue)
