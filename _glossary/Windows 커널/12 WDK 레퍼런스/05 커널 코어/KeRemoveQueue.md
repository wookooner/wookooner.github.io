---
title: "KeRemoveQueue"
ko: "큐에서 항목 제거"
kind: function
summary: "KeRemoveQueue 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[ntoskrnl.exe]]"
related: ["[[KeInsertHeadQueue]]", "[[KeInsertQueue]]", "[[PreviousMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keremovequeue"
---

## 공식 설명

> Learn more about the KeRemoveQueue function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Queue` | in, out | Pointer to an initialized queue object for which the caller provides resident storage in nonpaged pool. |  |
| `WaitMode` | in | The processor mode in which the caller is waiting, which can be either KernelMode or UserMode. | [[PreviousMode]], [[PreviousMode]] |
| `Timeout` | in, optional | Pointer to a variable that specifies the absolute or relative time, in units of 100 nanoseconds, at which the wait is to expire. |  |

## 반환값

KeRemoveQueue returns one of the following: * A pointer to a dequeued entry from the given queue object, if one is available. * STATUS_TIMEOUT, if the given Timeout interval expired before an entry became available * STATUS_USER_APC, if a user-mode APC was delivered in the context of the calling…

## 출처

- Microsoft Learn: [KeRemoveQueue](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keremovequeue)
