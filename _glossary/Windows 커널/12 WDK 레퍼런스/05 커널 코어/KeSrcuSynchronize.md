---
title: "KeSrcuSynchronize"
ko: "SRCU 읽기 측 구역 종료 대기"
kind: function
summary: "KeSrcuSynchronize 루틴은 SRCU(Sleepable Read-Copy-Update) 파티션에서 현재 활성 상태인 모든 읽기 측 임계 구역이 종료될 때까지 기다린다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeSrcuAllocate]]", "[[KeSrcuFree]]", "[[KeSrcuReadLock]]", "[[KeSrcuReadUnlock]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesrcusynchronize"
---

## 공식 설명

> The KeSrcuSynchronize routine waits until all currently active read-side critical sections for a Sleepable Read-Copy-Update (SRCU) partition have exited.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Rcu` | in | A pointer to the SRCU instance that was previously allocated by KeSrcuAllocate. | [[KeSrcuAllocate]] |

## 출처

- Microsoft Learn: [KeSrcuSynchronize](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesrcusynchronize)
