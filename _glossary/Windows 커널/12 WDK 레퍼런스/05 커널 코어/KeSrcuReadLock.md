---
title: "KeSrcuReadLock"
ko: "SRCU 읽기 측 임계 구역 진입"
kind: function
summary: "KeSrcuReadLock 루틴은 SRCU(Sleepable Read-Copy-Update) 파티션의 읽기 측 임계 구역에 진입한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KE_SRCU_LOCK]]", "[[KeSrcuAllocate]]", "[[KeSrcuFree]]", "[[KeSrcuReadUnlock]]", "[[KeSrcuSynchronize]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesrcureadlock"
---

## 공식 설명

> The KeSrcuReadLock routine enters a read-side critical section for a Sleepable Read-Copy-Update (SRCU) partition.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Rcu` | in | A pointer to the SRCU instance that was previously allocated by KeSrcuAllocate. | [[KeSrcuAllocate]] |
| `Lock` | out | A pointer to a KE_SRCU_LOCK structure that receives the lock context. | [[KE_SRCU_LOCK]], [[KeSrcuReadUnlock]] |

## 출처

- Microsoft Learn: [KeSrcuReadLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesrcureadlock)
