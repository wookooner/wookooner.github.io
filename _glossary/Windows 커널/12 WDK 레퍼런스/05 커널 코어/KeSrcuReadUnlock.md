---
title: "KeSrcuReadUnlock"
ko: "SRCU 읽기 측 임계 구역 종료"
kind: function
summary: "KeSrcuReadUnlock 루틴은 SRCU(Sleepable Read-Copy-Update) 파티션의 읽기 측 임계 구역을 빠져나온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KE_SRCU_LOCK]]", "[[KeSrcuAllocate]]", "[[KeSrcuFree]]", "[[KeSrcuReadLock]]", "[[KeSrcuSynchronize]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesrcureadunlock"
---

## 공식 설명

> The KeSrcuReadUnlock routine exits a read-side critical section for a Sleepable Read-Copy-Update (SRCU) partition.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Rcu` | in | A pointer to the SRCU instance that was used in the corresponding KeSrcuReadLock call. | [[KeSrcuReadLock]] |
| `Lock` | in | A pointer to the KE_SRCU_LOCK structure that was filled by the corresponding KeSrcuReadLock call. | [[KE_SRCU_LOCK]], [[KeSrcuReadLock]] |

## 출처

- Microsoft Learn: [KeSrcuReadUnlock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesrcureadunlock)
